// SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
// SPDX-License-Identifier: AGPL-3.0-only

// bitstort is the command-line client of the Bitstort server. Every command
// is one call of the management API; the answer is printed as JSON.
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"bitstort/internal/version"
)

const usage = `usage: bitstort <command>

  version                               print the version
  tenant list | create [-admin EMAIL] NAME [DISPLAY NAME]
  server                                the load of the server; with a token of the provider
  usage                                 what each tenant uses: devices, stored files, downloads
                                        by month; with a token of the provider
  settings [KEY=VALUE ...]              show or change the tenant's settings
  logo FILE.png | off                   the tenant's own logo in the web UI: a PNG of at most
                                        256 KiB, 32 to 512 pixels wide and high; off: Bitstort's
  metrics | audit
  audit export [-jsonl] [-from DAY] [-to DAY] [-q TEXT]
                                        the audit log as a file, oldest first: CSV, or JSON Lines

  device list [-overdue] [-not-seen DAYS] [-group NAME] [-search TEXT] [-limit N] [-offset N] [TAG]
  device show ID | create ID [NAME] | delete ID
  device tag ID [TAG ...]               set the device's tags (none: clear)
  device disable ID | enable ID
  device token ID                       new target token
  device rollback ID                    deploy the previous release again
  device channel ID [CHANNEL]           put the device on a channel (none: off)

  enrolment list [STATUS]               device keys: pending, preauthorized, accepted, rejected
  enrolment accept ID | reject ID | delete ID
  enrolment preauthorize DEVICE FILE    make a public key (PEM) known before the device connects

  device hardware ID [TYPE]             set the hardware type (none: as reported)
  device location ID [LOCATION]         set the location (none: no location)
  device metrics ID [HOURS]             the metrics of the last hours (24)
  group list | show NAME | delete NAME
  alert list [all] | clear ID           alerts on metrics: open, or all
  alert rules                           the rules that raise alerts
  alert rule add [-group G] METRIC above|below NUMBER
  alert rule delete ID                  delete a rule and its alerts
  alert webhook URL [SECRET] | off | test   the address the server posts to
  alert webhook events LIST                 what is posted: alerts,rollouts,deployments,
                                            deployment_failures,devices,vulnerabilities;
                                            "none" for nothing
  group create [-hardware TYPE] [-location L] [-tags a,b] NAME
                                        a name for the devices that match
  channel list | create NAME | delete NAME
  channel publish [-retries N] [-retry-wait TIME] [-window W] NAME RELEASE-ID [soft]
                                        deploy the release to the channel's devices
  channel unpublish NAME                the channel has no release

  release list | show ID | create NAME VERSION | delete [-force] ID
  release upload ID FILE                a .swu or .zck file
  release sbom ID FILE | off            the SBOM of the release: SPDX or CycloneDX, or a Yocto .spdx.tar.zst
  release packages ID [TEXT]            the packages its SBOM names
  release vulnerabilities ID [TEXT]     the vulnerabilities its SBOM records as fixed or not affecting it
  release cves [-all] [-severity LIST] [-text WORDS] ID [TEXT]
                                        the vulnerabilities the check against the database found in it;
                                        TEXT is words, !WORD leaves out
  cve decide [-release ID] [-severity LIST] [-text WORDS] not_affected|accepted|open REASON [CVE COMPONENT | TEXT]
                                        put a vulnerability in a piece of software away, with a reason,
                                        for all releases; with -release all open ones of that release
                                        that TEXT finds. "open" takes it back (REASON is "")
  cve decisions [TEXT]                  what was decided, by whom and why
  cves [-installed] [TEXT]              the open vulnerabilities of all releases, with the devices that run them
  release compare OLD NEW               what changes in the software from one release to another
  software find TEXT [VERSION]          the releases that hold a piece of software, and the devices on them;
                                        TEXT may be a CVE

  deploy [-retries N] [-retry-wait TIME] [-window W] [-log] DEVICE RELEASE-ID [soft]
  deployment list [DEVICE] | show ID | cancel ID

  rollout list | show ID
  rollout create [-tags a,b] [-group NAME] [-channel NAME] [-steps 10,50,100] [-success 100] [-error 10] [-timeout 72h] [-max-concurrent N] [-retries N] [-retry-wait TIME] [-window W]
                 [-metric "NAME above|below N"]... [-metric-percent 10] [-metric-wait 30m] [-soft] NAME RELEASE-ID
  rollout start [-at 2027-01-31T22:00:00Z] ID
  rollout approve [-remark TEXT] ID | deny [-remark TEXT] ID
  rollout pause ID | resume ID | stop ID | rollback ID | delete ID
  rollout again ID                      a new rollout like one that has ended, for the devices
                                        that did not install in it; it is created, not started
  rollout record [-csv] ID              the record of a rollout: release and hashes, who did what,
                                        and the result on each device; -csv: the devices as a table

  user list | set [-groups LIST] EMAIL ROLE | remove EMAIL
                                        -groups a,b limits the person to the devices of these groups
  token NAME [ROLE]                     new API token for the tenant, shown once
  token list | token delete ID          the tenant's API tokens; a deleted one is refused at once
  gateway-token                         new gateway token for the tenant
  ca list | add FILE | remove ID        trusted authorities for device certificates

Environment:
  BITSTORT_URL     address of the server, for example https://bitstort.example.com
  BITSTORT_TOKEN   API token
  BITSTORT_TENANT  tenant the commands work in (not needed for "tenant")
`

func die(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "bitstort: "+format+"\n", args...)
	os.Exit(1)
}

// request sends one API call and prints the answer. path is below
// /api/v1; body is nil, an io.Reader sent as it is, or a value sent as
// JSON.
func request(method, path string, body any) {
	base := strings.TrimRight(os.Getenv("BITSTORT_URL"), "/")
	if base == "" {
		die("BITSTORT_URL is not set")
	}
	var rd io.Reader
	switch b := body.(type) {
	case nil:
	case io.Reader:
		rd = b
	default:
		raw, err := json.Marshal(b)
		if err != nil {
			die("%v", err)
		}
		rd = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, base+"/api/v1"+path, rd)
	if err != nil {
		die("%v", err)
	}
	if f, ok := body.(*os.File); ok {
		if st, err := f.Stat(); err == nil {
			req.ContentLength = st.Size()
		}
	}
	req.Header.Set("Authorization", "Bearer "+os.Getenv("BITSTORT_TOKEN"))
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		die("%v", err)
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(res.Body)
	if err != nil {
		die("%v", err)
	}
	if res.StatusCode >= 300 {
		var e struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(raw, &e) == nil && e.Error != "" {
			die("%s (%s)", e.Error, res.Status)
		}
		die("%s", res.Status)
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return
	}
	var pretty bytes.Buffer
	if json.Indent(&pretty, raw, "", "  ") != nil {
		os.Stdout.Write(raw)
		return
	}
	pretty.WriteByte('\n')
	os.Stdout.Write(pretty.Bytes())
}

// tenant is the path of the tenant the commands work in.
func tenant() string {
	name := os.Getenv("BITSTORT_TENANT")
	if name == "" {
		die("BITSTORT_TENANT is not set")
	}
	return "/tenants/" + url.PathEscape(name)
}

func need(args []string, n int, what string) {
	if len(args) < n {
		die("usage: bitstort %s", what)
	}
}

func number(s, what string) int64 {
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		die("%s must be a number, not %q", what, s)
	}
	return n
}

func esc(s string) string { return url.PathEscape(s) }

func main() {
	args := os.Args[1:]
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		fmt.Print(usage)
		return
	}
	if args[0] == "version" || args[0] == "--version" {
		fmt.Println("bitstort", version.String())
		return
	}
	sub := ""
	if len(args) > 1 {
		sub = args[1]
	}
	rest := args[min(2, len(args)):]

	switch args[0] + " " + sub {
	case "tenant list":
		request("GET", "/tenants", nil)
	case "tenant create":
		need(rest, 1, "tenant create [-admin EMAIL] NAME [DISPLAY NAME]")
		body := map[string]string{}
		if rest[0] == "-admin" {
			need(rest, 3, "tenant create [-admin EMAIL] NAME [DISPLAY NAME]")
			body["admin_email"] = rest[1]
			rest = rest[2:]
		}
		body["name"], body["display_name"] = rest[0], strings.Join(rest[1:], " ")
		request("POST", "/tenants", body)

	case "device list":
		fs := flag.NewFlagSet("device list", flag.ExitOnError)
		overdue := fs.Bool("overdue", false, "devices that did not poll within twice the polling interval")
		notSeen := fs.Int("not-seen", 0, "devices not seen for this number of days")
		group := fs.String("group", "", "devices of this group")
		search := fs.String("search", "", "devices with this text in their id, name, hardware type, location, description or attributes")
		limit := fs.Int("limit", 0, "at most this many devices, up to 1000")
		offset := fs.Int("offset", 0, "leave out this many devices at the start")
		fs.Parse(rest)
		q := url.Values{}
		if *search != "" {
			q.Set("q", *search)
		}
		if *limit > 0 {
			q.Set("limit", strconv.Itoa(*limit))
		}
		if *offset > 0 {
			q.Set("offset", strconv.Itoa(*offset))
		}
		if fs.NArg() > 0 {
			q.Set("tag", fs.Arg(0))
		}
		if *overdue {
			q.Set("overdue", "true")
		}
		if *notSeen > 0 {
			q.Set("not_seen_days", strconv.Itoa(*notSeen))
		}
		if *group != "" {
			q.Set("group", *group)
		}
		path := tenant() + "/devices"
		if len(q) > 0 {
			path += "?" + q.Encode()
		}
		request("GET", path, nil)
	case "device show":
		need(rest, 1, "device show ID")
		request("GET", tenant()+"/devices/"+esc(rest[0]), nil)
	case "device create":
		need(rest, 1, "device create ID [NAME]")
		request("POST", tenant()+"/devices", map[string]string{"controller_id": rest[0], "name": strings.Join(rest[1:], " ")})
	case "device delete":
		need(rest, 1, "device delete ID")
		request("DELETE", tenant()+"/devices/"+esc(rest[0]), nil)
	case "device tag":
		need(rest, 1, "device tag ID [TAG ...]")
		request("PATCH", tenant()+"/devices/"+esc(rest[0]), map[string]any{"tags": append([]string{}, rest[1:]...)})
	case "device disable", "device enable":
		need(rest, 1, "device "+sub+" ID")
		request("PATCH", tenant()+"/devices/"+esc(rest[0]), map[string]any{"disabled": sub == "disable"})
	case "device token":
		need(rest, 1, "device token ID")
		request("POST", tenant()+"/devices/"+esc(rest[0])+"/token", nil)
	case "device channel":
		need(rest, 1, "device channel ID [CHANNEL]")
		channel := ""
		if len(rest) > 1 {
			channel = rest[1]
		}
		request("PATCH", tenant()+"/devices/"+esc(rest[0]), map[string]any{"channel": channel})
	case "enrolment list":
		query := ""
		if len(rest) > 0 {
			query = "?status=" + esc(rest[0])
		}
		request("GET", tenant()+"/enrolments"+query, nil)
	case "enrolment accept", "enrolment reject":
		need(rest, 1, args[0]+" "+args[1]+" ID")
		request("POST", tenant()+"/enrolments/"+esc(rest[0])+"/"+args[1], nil)
	case "enrolment delete":
		need(rest, 1, "enrolment delete ID")
		request("DELETE", tenant()+"/enrolments/"+esc(rest[0]), nil)
	case "enrolment preauthorize":
		need(rest, 2, "enrolment preauthorize DEVICE FILE")
		key, err := os.ReadFile(rest[1])
		if err != nil {
			die("%v", err)
		}
		request("POST", tenant()+"/enrolments", map[string]string{"controller_id": rest[0], "public_key": string(key)})
	case "device metrics":
		need(rest, 1, "device metrics ID [HOURS]")
		path := tenant() + "/devices/" + esc(rest[0]) + "/metrics"
		if len(rest) > 1 {
			path += "?hours=" + url.QueryEscape(rest[1])
		}
		request("GET", path, nil)
	case "device hardware", "device location":
		need(rest, 1, "device "+sub+" ID [VALUE]")
		value := ""
		if len(rest) > 1 {
			value = rest[1]
		}
		request("PATCH", tenant()+"/devices/"+esc(rest[0]), map[string]any{sub: value})
	case "alert list":
		// alert list [all]: the open alerts, or the cleared ones as well
		path := tenant() + "/alerts"
		if len(rest) > 0 && rest[0] == "all" {
			path += "?state=all"
		}
		request("GET", path, nil)
	case "alert clear":
		need(rest, 1, "alert clear ID")
		request("POST", tenant()+"/alerts/"+esc(rest[0])+"/clear", nil)
	case "alert webhook":
		const usage = "alert webhook URL [SECRET] | off | test | events LIST"
		need(rest, 1, usage)
		switch {
		case rest[0] == "events":
			need(rest, 2, usage)
			events := []string{}
			if rest[1] != "none" {
				events = strings.Split(rest[1], ",")
			}
			request("PUT", tenant()+"/alert-webhook", map[string]any{"events": events})
		case rest[0] == "test":
			request("POST", tenant()+"/alert-webhook/test", nil)
		case rest[0] == "off":
			request("PUT", tenant()+"/alert-webhook", map[string]any{"url": ""})
		case len(rest) > 1:
			request("PUT", tenant()+"/alert-webhook", map[string]any{"url": rest[0], "secret": rest[1]})
		default:
			request("PUT", tenant()+"/alert-webhook", map[string]any{"url": rest[0]})
		}
	case "alert rules":
		request("GET", tenant()+"/alert-rules", nil)
	case "alert rule":
		const usage = "alert rule add [-group G] METRIC above|below NUMBER, or alert rule delete ID"
		need(rest, 2, usage)
		if rest[0] == "delete" {
			request("DELETE", tenant()+"/alert-rules/"+esc(rest[1]), nil)
			return
		}
		if rest[0] != "add" {
			die("usage: bitstort %s", usage)
		}
		fs := flag.NewFlagSet("alert rule add", flag.ExitOnError)
		group := fs.String("group", "", "only for the devices of this group")
		fs.Parse(rest[1:])
		need(fs.Args(), 3, usage)
		limit, err := strconv.ParseFloat(fs.Arg(2), 64)
		if err != nil {
			die("alert rule: %q is not a number", fs.Arg(2))
		}
		request("POST", tenant()+"/alert-rules", map[string]any{"metric": fs.Arg(0), "op": fs.Arg(1),
			"threshold": limit, "group": *group})
	case "group list":
		request("GET", tenant()+"/groups", nil)
	case "group show":
		need(rest, 1, "group show NAME")
		request("GET", tenant()+"/groups/"+esc(rest[0]), nil)
	case "group delete":
		need(rest, 1, "group delete NAME")
		request("DELETE", tenant()+"/groups/"+esc(rest[0]), nil)
	case "group create":
		fs := flag.NewFlagSet("group create", flag.ExitOnError)
		hardware := fs.String("hardware", "", "devices of this hardware type")
		location := fs.String("location", "", "devices at this location")
		tags := fs.String("tags", "", "devices with all of these tags, separated by commas")
		fs.Parse(rest)
		need(fs.Args(), 1, "group create [-hardware TYPE] [-location L] [-tags a,b] NAME")
		body := map[string]any{"name": fs.Arg(0), "hardware": *hardware, "location": *location}
		if *tags != "" {
			body["tags"] = strings.Split(*tags, ",")
		}
		request("POST", tenant()+"/groups", body)
	case "channel list":
		request("GET", tenant()+"/channels", nil)
	case "channel create":
		need(rest, 1, "channel create NAME")
		request("POST", tenant()+"/channels", map[string]string{"name": rest[0]})
	case "channel delete":
		need(rest, 1, "channel delete NAME")
		request("DELETE", tenant()+"/channels/"+esc(rest[0]), nil)
	case "channel publish":
		fs := flag.NewFlagSet("channel publish", flag.ExitOnError)
		retry := retryFlags(fs)
		fs.Parse(rest)
		rest = fs.Args()
		need(rest, 2, "channel publish [-retries N] [-retry-wait TIME] [-window W] NAME RELEASE-ID [soft]")
		body := map[string]any{"release_id": number(rest[1], "RELEASE-ID")}
		if len(rest) > 2 {
			body["type"] = rest[2]
		}
		retry(fs, body)
		request("POST", tenant()+"/channels/"+esc(rest[0])+"/publish", body)
	case "channel unpublish":
		need(rest, 1, "channel unpublish NAME")
		request("POST", tenant()+"/channels/"+esc(rest[0])+"/publish", map[string]any{"release_id": nil})
	case "device rollback":
		need(rest, 1, "device rollback ID")
		request("POST", tenant()+"/devices/"+esc(rest[0])+"/rollback", nil)

	case "release list":
		request("GET", tenant()+"/releases", nil)
	case "release show":
		need(rest, 1, "release show ID")
		request("GET", tenant()+"/releases/"+esc(rest[0]), nil)
	case "release create":
		need(rest, 2, "release create NAME VERSION")
		request("POST", tenant()+"/releases", map[string]string{"name": rest[0], "version": rest[1]})
	case "release delete":
		force := ""
		if len(rest) > 0 && rest[0] == "-force" {
			force, rest = "?force=true", rest[1:]
		}
		need(rest, 1, "release delete [-force] ID")
		request("DELETE", tenant()+"/releases/"+esc(rest[0])+force, nil)
	case "release upload":
		need(rest, 2, "release upload ID FILE")
		f, err := os.Open(rest[1])
		if err != nil {
			die("%v", err)
		}
		defer f.Close()
		name := rest[1][strings.LastIndexAny(rest[1], `/\`)+1:]
		request("PUT", tenant()+"/releases/"+esc(rest[0])+"/artifacts/"+esc(name), f)
	case "release sbom":
		need(rest, 2, "release sbom ID FILE | off")
		if rest[1] == "off" {
			request("DELETE", tenant()+"/releases/"+esc(rest[0])+"/sbom", nil)
			return
		}
		f, err := os.Open(rest[1])
		if err != nil {
			die("%v", err)
		}
		defer f.Close()
		name := rest[1][strings.LastIndexAny(rest[1], `/\`)+1:]
		request("PUT", tenant()+"/releases/"+esc(rest[0])+"/sbom?filename="+url.QueryEscape(name), f)
	case "release packages":
		need(rest, 1, "release packages ID [TEXT]")
		q := ""
		if len(rest) > 1 {
			q = "?q=" + url.QueryEscape(rest[1])
		}
		request("GET", tenant()+"/releases/"+esc(rest[0])+"/sbom/packages"+q, nil)
	case "release vulnerabilities":
		need(rest, 1, "release vulnerabilities ID [TEXT]")
		q := ""
		if len(rest) > 1 {
			q = "?q=" + url.QueryEscape(rest[1])
		}
		request("GET", tenant()+"/releases/"+esc(rest[0])+"/sbom/vulnerabilities"+q, nil)
	case "cve decide":
		const usage = "cve decide [-release ID] [-severity LIST] [-text WORDS] not_affected|accepted|open REASON [CVE COMPONENT | TEXT]"
		fs := flag.NewFlagSet("cve decide", flag.ExitOnError)
		release := fs.Int64("release", 0, "all open vulnerabilities of this release that the search finds")
		severity := fs.String("severity", "", "with -release: only these, such as medium,low")
		text := fs.String("text", "", "with -release: only those with these words in their description")
		fs.Parse(rest)
		need(fs.Args(), 2, usage)
		body := map[string]any{"decision": fs.Arg(0), "reason": fs.Arg(1)}
		if *release != 0 {
			body["release"], body["severity"], body["text"] = *release, *severity, *text
			body["q"] = strings.Join(fs.Args()[2:], " ")
		} else {
			need(fs.Args(), 4, usage)
			body["findings"] = []map[string]string{{"id": fs.Arg(2), "component": fs.Arg(3)}}
		}
		request("POST", tenant()+"/cve-decisions", body)
	case "cve decisions":
		q := ""
		if len(rest) > 0 {
			q = "?q=" + url.QueryEscape(strings.Join(rest, " "))
		}
		request("GET", tenant()+"/cve-decisions"+q, nil)
	case "release cves":
		fs := flag.NewFlagSet("release cves", flag.ExitOnError)
		all := fs.Bool("all", false, "also those that are fixed, do not apply or are accepted")
		severity := fs.String("severity", "", "only these, such as critical,high")
		text := fs.String("text", "", "only those with these words in their description; !WORD leaves out")
		fs.Parse(rest)
		need(fs.Args(), 1, "release cves [-all] ID [TEXT]")
		q := url.Values{}
		if *all {
			q.Set("state", "all")
		}
		if *severity != "" {
			q.Set("severity", *severity)
		}
		if *text != "" {
			q.Set("text", *text)
		}
		if fs.NArg() > 1 {
			q.Set("q", strings.Join(fs.Args()[1:], " "))
		}
		request("GET", tenant()+"/releases/"+esc(fs.Arg(0))+"/cves?"+q.Encode(), nil)
	case "release compare":
		need(rest, 2, "release compare OLD NEW")
		request("GET", tenant()+"/releases/"+esc(rest[1])+"/sbom/compare?with="+url.QueryEscape(rest[0]), nil)
	case "software find":
		need(rest, 1, "software find TEXT [VERSION]")
		q := url.Values{"q": {rest[0]}}
		if len(rest) > 1 {
			q.Set("version", rest[1])
		}
		request("GET", tenant()+"/software?"+q.Encode(), nil)

	case "deployment list":
		q := ""
		if len(rest) > 0 {
			q = "?device=" + url.QueryEscape(rest[0])
		}
		request("GET", tenant()+"/deployments"+q, nil)
	case "deployment show":
		need(rest, 1, "deployment show ID")
		request("GET", tenant()+"/deployments/"+esc(rest[0]), nil)
	case "deployment cancel":
		need(rest, 1, "deployment cancel ID")
		request("POST", tenant()+"/deployments/"+esc(rest[0])+"/cancel", nil)

	case "rollout list":
		request("GET", tenant()+"/rollouts", nil)
	case "rollout show":
		need(rest, 1, "rollout show ID")
		request("GET", tenant()+"/rollouts/"+esc(rest[0]), nil)
	case "rollout create":
		fs := flag.NewFlagSet("rollout create", flag.ExitOnError)
		tags := fs.String("tags", "", "devices with all of these tags, separated by commas; empty: all devices")
		channel := fs.String("channel", "", "devices of this channel")
		group := fs.String("group", "", "devices of this group")
		steps := fs.String("steps", "100", "share of the devices reached after each step, in percent")
		success := fs.Int("success", 100, "a step is done when this share of its devices has installed, in percent")
		errorPct := fs.Int("error", 10, "pause when more than this share of a step's devices fails, in percent")
		soft := fs.Bool("soft", false, "a soft deployment in place of a forced one")
		maxConcurrent := fs.Int("max-concurrent", 0, "at most this many of the rollout's devices update at the same time")
		timeout := fs.Duration("timeout", 0, "time limit for a step, such as 72h; after it the devices that have not answered are left behind")
		var conditions []map[string]any
		fs.Func("metric", "pause when devices are beyond this after the update, such as \"temp_c above 80\"; can be given several times", func(v string) error {
			words := strings.Fields(v)
			if len(words) != 3 {
				return fmt.Errorf("write it as: METRIC above|below NUMBER")
			}
			limit, err := strconv.ParseFloat(words[2], 64)
			if err != nil {
				return fmt.Errorf("%q is not a number", words[2])
			}
			conditions = append(conditions, map[string]any{"metric": words[0], "op": words[1], "threshold": limit})
			return nil
		})
		metricPct := fs.Int("metric-percent", 10, "with -metric: pause when more than this share of the devices that reported is beyond a limit, in percent")
		metricWait := fs.Duration("metric-wait", 0, "with -metric: how long a step is watched after its devices have installed, such as 30m; default twice the metrics interval")
		retry := retryFlags(fs)
		fs.Parse(rest)
		need(fs.Args(), 2, "rollout create [options] NAME RELEASE-ID")
		body := map[string]any{"name": fs.Arg(0), "release_id": number(fs.Arg(1), "RELEASE-ID"),
			"success_percent": *success, "error_percent": *errorPct, "filter": map[string]any{}}
		filter := map[string]any{}
		if *tags != "" {
			filter["tags"] = strings.Split(*tags, ",")
		}
		if *group != "" {
			filter["group"] = *group
		}
		if *channel != "" {
			filter["channel"] = *channel
		}
		body["filter"] = filter
		if *timeout > 0 {
			body["step_timeout_seconds"] = int(timeout.Seconds())
		}
		if *maxConcurrent > 0 {
			body["max_concurrent"] = *maxConcurrent
		}
		if conditions != nil {
			body["metric_conditions"], body["metric_fail_percent"] = conditions, *metricPct
			if *metricWait > 0 {
				body["metric_wait_seconds"] = int(metricWait.Seconds())
			}
		}
		retry(fs, body)
		var list []int64
		for _, s := range strings.Split(*steps, ",") {
			list = append(list, number(strings.TrimSpace(s), "a step"))
		}
		body["steps"] = list
		if *soft {
			body["type"] = "soft"
		}
		request("POST", tenant()+"/rollouts", body)
	case "rollout start":
		fs := flag.NewFlagSet("rollout start", flag.ExitOnError)
		at := fs.String("at", "", "start time, for example 2027-01-31T22:00:00Z; empty: now")
		fs.Parse(rest)
		need(fs.Args(), 1, "rollout start [-at TIME] ID")
		var body any
		if *at != "" {
			t, err := time.Parse(time.RFC3339, *at)
			if err != nil {
				die("-at must look like 2027-01-31T22:00:00Z")
			}
			body = map[string]any{"start_at": t}
		}
		request("POST", tenant()+"/rollouts/"+esc(fs.Arg(0))+"/start", body)
	case "rollout approve", "rollout deny":
		fs := flag.NewFlagSet("rollout "+sub, flag.ExitOnError)
		remark := fs.String("remark", "", "a remark that is kept with the decision")
		fs.Parse(rest)
		need(fs.Args(), 1, "rollout "+sub+" [-remark TEXT] ID")
		request("POST", tenant()+"/rollouts/"+esc(fs.Arg(0))+"/"+sub, map[string]any{"remark": *remark})
	case "rollout pause", "rollout resume", "rollout stop", "rollout rollback", "rollout again":
		need(rest, 1, "rollout "+sub+" ID")
		request("POST", tenant()+"/rollouts/"+esc(rest[0])+"/"+sub, nil)
	case "rollout record":
		format := ""
		if len(rest) > 0 && rest[0] == "-csv" {
			format, rest = "?format=csv", rest[1:]
		}
		need(rest, 1, "rollout record [-csv] ID")
		request("GET", tenant()+"/rollouts/"+esc(rest[0])+"/record"+format, nil)
	case "audit export":
		const usage = "audit export [-jsonl] [-from DAY] [-to DAY] [-q TEXT]"
		query := url.Values{}
		for len(rest) > 0 {
			switch {
			case rest[0] == "-jsonl":
				query.Set("format", "jsonl")
				rest = rest[1:]
			case len(rest) > 1 && (rest[0] == "-from" || rest[0] == "-to" || rest[0] == "-q"):
				query.Set(rest[0][1:], rest[1])
				rest = rest[2:]
			default:
				die("usage: %s", usage)
			}
		}
		request("GET", tenant()+"/audit/export?"+query.Encode(), nil)
	case "rollout delete":
		need(rest, 1, "rollout delete ID")
		request("DELETE", tenant()+"/rollouts/"+esc(rest[0]), nil)

	case "user list":
		request("GET", tenant()+"/users", nil)
	case "user set":
		const usage = "user set [-groups LIST] EMAIL ROLE"
		fs := flag.NewFlagSet("user set", flag.ExitOnError)
		groups := fs.String("groups", "", "limit the person to the devices of these groups; \"none\" for no device")
		fs.Parse(rest)
		need(fs.Args(), 2, usage)
		person := map[string]any{"email": fs.Arg(0), "role": fs.Arg(1)}
		switch *groups {
		case "":
		case "none":
			person["groups"] = []string{}
		default:
			person["groups"] = strings.Split(*groups, ",")
		}
		request("POST", tenant()+"/users", person)
	case "user remove":
		need(rest, 1, "user remove EMAIL")
		request("DELETE", tenant()+"/users/"+esc(rest[0]), nil)

	case "ca list":
		request("GET", tenant()+"/cas", nil)
	case "ca add":
		need(rest, 1, "ca add FILE")
		pem, err := os.ReadFile(rest[0])
		if err != nil {
			die("%v", err)
		}
		request("POST", tenant()+"/cas", map[string]string{"pem": string(pem)})
	case "ca remove":
		need(rest, 1, "ca remove ID")
		request("DELETE", tenant()+"/cas/"+esc(rest[0]), nil)

	default:
		// Commands without a sub-command.
		rest = args[1:]
		switch args[0] {
		case "logo":
			need(rest, 1, "logo FILE.png | off")
			if rest[0] == "off" {
				request("DELETE", tenant()+"/logo", nil)
				return
			}
			f, err := os.Open(rest[0])
			if err != nil {
				die("%v", err)
			}
			defer f.Close()
			request("PUT", tenant()+"/logo", f)
		case "server":
			request("GET", "/server", nil)
		case "usage":
			request("GET", "/usage", nil)
		case "cves":
			fs := flag.NewFlagSet("cves", flag.ExitOnError)
			installed := fs.Bool("installed", false, "only those in a release that a device runs")
			fs.Parse(args[1:])
			q := url.Values{}
			if *installed {
				q.Set("installed", "true")
			}
			if fs.NArg() > 0 {
				q.Set("q", fs.Arg(0))
			}
			request("GET", tenant()+"/cves?"+q.Encode(), nil)
		case "metrics":
			request("GET", tenant()+"/metrics", nil)
		case "audit":
			request("GET", tenant()+"/audit", nil)
		case "gateway-token":
			request("POST", tenant()+"/gateway-token", nil)
		case "token":
			need(rest, 1, "token NAME [ROLE] | list | delete ID")
			if rest[0] == "list" && len(rest) == 1 {
				request("GET", tenant()+"/tokens", nil)
				return
			}
			if rest[0] == "delete" && len(rest) == 2 {
				request("DELETE", tenant()+"/tokens/"+esc(rest[1]), nil)
				return
			}
			body := map[string]string{"name": rest[0]}
			if len(rest) > 1 {
				body["role"] = rest[1]
			}
			request("POST", tenant()+"/tokens", body)
		case "deploy":
			fs := flag.NewFlagSet("deploy", flag.ExitOnError)
			retry := retryFlags(fs)
			log := fs.Bool("log", false, "ask the device for the log of the installation also when it goes well")
			fs.Parse(rest)
			rest = fs.Args()
			need(rest, 2, "deploy [-retries N] [-retry-wait TIME] [-window W] [-log] DEVICE RELEASE-ID [soft]")
			body := map[string]any{"controller_id": rest[0], "release_id": number(rest[1], "RELEASE-ID")}
			if *log {
				body["log"] = true
			}
			if len(rest) > 2 {
				body["type"] = rest[2]
			}
			retry(fs, body)
			request("POST", tenant()+"/deployments", body)
		case "settings":
			if len(rest) == 0 {
				request("GET", tenant(), nil)
				return
			}
			body := map[string]any{}
			for _, kv := range rest {
				k, v, ok := strings.Cut(kv, "=")
				if !ok {
					die("settings: %q is not KEY=VALUE", kv)
				}
				// Numbers, true, false and null as such; anything else
				// as text.
				var parsed any
				if json.Unmarshal([]byte(v), &parsed) != nil {
					parsed = v
				}
				body[k] = parsed
			}
			request("PATCH", tenant(), body)
		default:
			fmt.Fprint(os.Stderr, usage)
			os.Exit(2)
		}
	}
}

// retryFlags adds the flags of the automatic retry and of the
// maintenance window to a command. The
// function it returns puts those that were given into the request.
func retryFlags(fs *flag.FlagSet) func(*flag.FlagSet, map[string]any) {
	retries := fs.Int("retries", 0, "deploy again this often to a device whose update fails")
	wait := fs.Duration("retry-wait", 5*time.Minute, "wait before the first retry; doubled for each one after")
	win := fs.String("window", "", `maintenance window, such as "sat,sun 22:00 6h Europe/Berlin"; "tenant" for the tenant's, "none" for none`)
	return func(fs *flag.FlagSet, body map[string]any) {
		fs.Visit(func(f *flag.Flag) {
			switch f.Name {
			case "retries":
				body["retries"] = *retries
			case "retry-wait":
				body["retry_wait_seconds"] = int(wait.Seconds())
			case "window":
				body["maintenance_window"] = *win
			}
		})
	}
}
