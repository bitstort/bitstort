// SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
// SPDX-License-Identifier: AGPL-3.0-only

// bitstortd is the Bitstort server for SWUpdate devices.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"bitstort/internal/api"
	"bitstort/internal/artifact"
	"bitstort/internal/config"
	"bitstort/internal/store"
	"bitstort/internal/version"
)

const usage = `usage: bitstortd <command>

  serve                      migrate the database and run the server
  migrate                    migrate the database and exit
  token [-tenant T] [-role R] -name N
                             create a management API token and print it once;
                             without -tenant it is a provider token
  token [-tenant T] -list    the tokens, of the provider or of the tenant
  token -remove ID           delete a token: it is refused from now on
  user [-tenant T] [-role R] -email E
                             let the person with this e-mail address log in,
                             with the role admin, operator or viewer (default);
                             without -tenant as a person of the provider
  user [-tenant T] -remove -email E
                             take that access away again
  version                    print the version and exit

Settings come from the environment:
  BITSTORT_DATABASE_URL        postgres://user:password@host/db  (required)
  BITSTORT_LISTEN              listen address, default :8080
  BITSTORT_DATA_DIR            where uploaded files are kept, default ./data
  BITSTORT_PUBLIC_URL          address devices reach the server at
  BITSTORT_TRUST_PROXY         true behind a reverse proxy
  BITSTORT_TLS_CERT, BITSTORT_TLS_KEY   serve HTTPS directly
  BITSTORT_MAX_ARTIFACT_BYTES  largest upload, default 4 GiB
  BITSTORT_DOWNLOAD_URL_TTL    validity of download addresses, default 24h
  BITSTORT_MAX_CONCURRENT_UPDATES
                            at most this many updates under way at the same
                            time, over all tenants; default 0, no limit
  BITSTORT_OIDC_ISSUER, BITSTORT_OIDC_CLIENT_ID, BITSTORT_OIDC_CLIENT_SECRET
                            the identity provider people log in with; its
                            redirect address is <public URL>/auth/callback.
                            Without it there is no web UI, only API tokens
  BITSTORT_OIDC_ALLOW_UNVERIFIED_EMAIL
                            true if the server's identity provider does not
                            mark e-mail addresses as verified (Microsoft
                            Entra ID). A tenant's own has its own setting
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	var err error
	switch os.Args[1] {
	case "version":
		fmt.Println("bitstortd", version.String())
	case "serve":
		err = serve(ctx, log)
	case "migrate":
		err = withStore(ctx, log, func(*store.Store, config.Config) error { return nil })
	case "token":
		err = createToken(ctx, log, os.Args[2:])
	case "user":
		err = setUser(ctx, log, os.Args[2:])
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	if err != nil {
		log.Error(err.Error())
		os.Exit(1)
	}
}

// withStore opens the database, migrates it and runs fn.
func withStore(ctx context.Context, log *slog.Logger, fn func(*store.Store, config.Config) error) error {
	cfg, err := config.FromEnv()
	if err != nil {
		return err
	}
	st, err := store.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		return err
	}
	defer st.Close()
	if err := st.Migrate(ctx); err != nil {
		return err
	}
	bypass, err := st.RoleBypassesIsolation(ctx)
	if err != nil {
		return err
	}
	if bypass {
		log.Warn("the database role is a superuser or has BYPASSRLS: " +
			"tenant isolation in the database is not in effect, use an ordinary role")
	}
	return fn(st, cfg)
}

func serve(ctx context.Context, log *slog.Logger) error {
	return withStore(ctx, log, func(st *store.Store, cfg config.Config) error {
		art, err := artifact.NewStorage(cfg.DataDir)
		if err != nil {
			return err
		}
		urlKey, err := st.Secret(ctx, "download-url-key", 32)
		if err != nil {
			return err
		}
		server := api.New(st, art, cfg, log, urlKey)
		srv := &http.Server{
			Addr:              cfg.Listen,
			Handler:           server.Handler(),
			ReadHeaderTimeout: 10 * time.Second,
			IdleTimeout:       2 * time.Minute,
			// A device may present a certificate; it is checked per
			// tenant, not in the handshake.
			TLSConfig: &tls.Config{ClientAuth: tls.RequestClientCert, MinVersion: tls.VersionTLS12},
		}
		go server.RunRolloutEngine(ctx, 5*time.Second)
		go server.RunCVECheck(ctx)
		go server.RunHousekeeping(ctx, time.Hour)
		go server.RunDeviceHub(ctx)
		errc := make(chan error, 1)
		go func() {
			log.Info("listening", "address", cfg.Listen, "tls", cfg.TLSCert != "", "version", version.String())
			if cfg.TLSCert != "" {
				errc <- srv.ListenAndServeTLS(cfg.TLSCert, cfg.TLSKey)
			} else {
				errc <- srv.ListenAndServe()
			}
		}()
		select {
		case err := <-errc:
			return err
		case <-ctx.Done():
		}
		shutdown, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdown); err != nil && !errors.Is(err, context.DeadlineExceeded) {
			return err
		}
		return nil
	})
}

func createToken(ctx context.Context, log *slog.Logger, args []string) error {
	fs := flag.NewFlagSet("token", flag.ExitOnError)
	tenantName := fs.String("tenant", "", "tenant the token belongs to; empty for a provider token")
	name := fs.String("name", "", "a name for the token, shown in the audit log")
	role := fs.String("role", "admin", "admin, operator or viewer")
	list := fs.Bool("list", false, "list the tokens, of the provider or with -tenant of a tenant")
	remove := fs.Int64("remove", 0, "delete the token with this id")
	fs.Parse(args)
	if *list || *remove != 0 {
		return withStore(ctx, log, func(st *store.Store, cfg config.Config) error {
			if *remove != 0 {
				tag, err := st.Pool.Exec(ctx, `DELETE FROM api_tokens WHERE id = $1`, *remove)
				if err == nil && tag.RowsAffected() == 0 {
					err = fmt.Errorf("token: there is no token %d", *remove)
				}
				return err
			}
			rows, err := st.Pool.Query(ctx, `SELECT t.id, t.name, t.role, t.created_at, t.last_used FROM api_tokens t
				LEFT JOIN tenants n ON n.id = t.tenant_id
				WHERE ($1 = '' AND t.tenant_id IS NULL) OR n.name = $1 ORDER BY t.id`, *tenantName)
			if err != nil {
				return err
			}
			defer rows.Close()
			for rows.Next() {
				var id int64
				var name, role string
				var created time.Time
				var used *time.Time
				if err := rows.Scan(&id, &name, &role, &created, &used); err != nil {
					return err
				}
				last := "never used"
				if used != nil {
					last = "last used " + used.UTC().Format(time.RFC3339)
				}
				fmt.Printf("%d\t%s\t%s\tcreated %s\t%s\n", id, name, role, created.UTC().Format(time.RFC3339), last)
			}
			return rows.Err()
		})
	}
	if *name == "" {
		return errors.New("token: -name is required")
	}
	if *role != "admin" && *role != "operator" && *role != "viewer" {
		return errors.New("token: -role must be admin, operator or viewer")
	}
	return withStore(ctx, log, func(st *store.Store, cfg config.Config) error {
		var tenantID *int64
		if *tenantName != "" {
			tenant, err := st.TenantByName(ctx, *tenantName)
			if err != nil {
				return fmt.Errorf("tenant %q: %w", *tenantName, err)
			}
			tenantID = &tenant.ID
		}
		token, err := api.NewToken()
		if err != nil {
			return err
		}
		if _, err := st.Pool.Exec(ctx, `INSERT INTO api_tokens (tenant_id, name, token_hash, role) VALUES ($1, $2, $3, $4)`,
			tenantID, *name, api.HashToken(token), *role); err != nil {
			return err
		}
		fmt.Println(token)
		return nil
	})
}

func setUser(ctx context.Context, log *slog.Logger, args []string) error {
	fs := flag.NewFlagSet("user", flag.ExitOnError)
	tenantName := fs.String("tenant", "", "tenant the person works in; empty for a person of the provider")
	email := fs.String("email", "", "the address the person logs in with at the identity provider")
	role := fs.String("role", "viewer", "admin, operator or viewer")
	remove := fs.Bool("remove", false, "take the person's access away, in place of giving it")
	fs.Parse(args)
	if *role != "admin" && *role != "operator" && *role != "viewer" {
		return errors.New("user: -role must be admin, operator or viewer")
	}
	address := strings.ToLower(strings.TrimSpace(*email))
	if !strings.Contains(address, "@") {
		return errors.New("user: -email is required")
	}
	return withStore(ctx, log, func(st *store.Store, cfg config.Config) error {
		var tenantID *int64
		if *tenantName != "" {
			tenant, err := st.TenantByName(ctx, *tenantName)
			if err != nil {
				return fmt.Errorf("tenant %q: %w", *tenantName, err)
			}
			tenantID = &tenant.ID
		}
		// A person of the provider and a person of a tenant with the same
		// address are two entries: only the one that was named goes.
		if *remove {
			tag, err := st.Pool.Exec(ctx, `DELETE FROM users WHERE tenant_id IS NOT DISTINCT FROM $1 AND email = $2`,
				tenantID, address)
			if err != nil {
				return err
			}
			if tag.RowsAffected() == 0 {
				where := "of the provider"
				if *tenantName != "" {
					where = "in tenant " + *tenantName
				}
				return fmt.Errorf("user: nobody %s has the address %s", where, address)
			}
			log.Info("user removed", "email", address, "tenant", *tenantName)
			return nil
		}
		_, err := st.Pool.Exec(ctx, `INSERT INTO users (tenant_id, email, role) VALUES ($1, $2, $3)
			ON CONFLICT (tenant_id, email) DO UPDATE SET role = EXCLUDED.role`, tenantID, address, *role)
		return err
	})
}
