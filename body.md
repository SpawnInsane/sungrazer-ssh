# Release notes

- docs.sungrazer.dev now refreshes after every stable release, so its changelog page includes the release that was just published.
- docs.sungrazer.dev now loads its stylesheet, scripts, fonts, and logo with content-hashed URLs, so style and script updates appear right away instead of waiting on a stale cache.
- Sync random salts, nonces, data keys, and recovery codes are now drawn directly from the operating system's random source with no intermediate zero-filled buffer; sync behaves exactly as before.
- The Sungrazer Sync relay now trims trailing slashes from its configured public URL in linear time, so a `PUBLIC_URL` with many slashes can no longer slow down the emailed claim and recovery links.
- docs.sungrazer.dev now sanitizes page text and heading anchors more strictly, so crafted HTML in release notes cannot leak script text into search results or leave a tag fragment in an anchor id.
