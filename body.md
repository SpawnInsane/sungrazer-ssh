# Release notes

- docs.sungrazer.dev now refreshes after every stable release, so its changelog page includes the release that was just published.
- docs.sungrazer.dev now loads its stylesheet, scripts, fonts, and logo with content-hashed URLs, so style and script updates appear right away instead of waiting on a stale cache.
- The Sungrazer Sync relay now trims trailing slashes from its configured public URL in linear time, so a `PUBLIC_URL` with many slashes can no longer slow down the emailed claim and recovery links.
