# Logos

| File | What it is |
|---|---|
| `bitstort-logo.svg` | The logo with the name, for light backgrounds |
| `bitstort-logo-dark.svg` | The logo with the name, for dark backgrounds |
| `bitstort-icon.svg` | The drawing without the name, square, for light backgrounds |
| `bitstort-icon-dark.svg` | The same for dark backgrounds |
| `bitstort-monochrome.svg` | The logo in one colour; it takes the colour of the text around it (`currentColor`) |
| `bitstort-social-banner.svg` | A banner of 1280 x 640 for link previews and project pages |

The name is set in the system's font, so it looks a little different from
one machine to another.

The web UI carries its own copies of the two icons in
`internal/api/ui/logo.svg` and `logo-dark.svg`, because the server can only
build in files from there. Change them together with the icons here.
