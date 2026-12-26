# Release notes

- docs.sungrazer.dev now refreshes after every stable release, so its changelog page includes the release that was just published.
- docs.sungrazer.dev now loads its stylesheet, scripts, fonts, and logo with content-hashed URLs, so style and script updates appear right away instead of waiting on a stale cache.
- docs.sungrazer.dev now sanitizes page text and heading anchors more strictly, so crafted HTML in release notes cannot leak script text into search results or leave a tag fragment in an anchor id.
