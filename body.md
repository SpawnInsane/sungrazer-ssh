# Release notes
- The Settings window is larger, and its panes no longer clip controls or show a horizontal scrollbar when their content is taller than the window.
- The website now shows the latest stable release version from the first paint instead of briefly flashing an older version while the live release data loads.
- The website's feature tour now shows the Command Dock in place of the retired Command Library pane, with an up-to-date Settings screenshot.
- A release build whose macOS installer job is cancelled before GitHub assigns it a hosted runner is now retried automatically, up to eight attempts, instead of waiting for a manual re-run; a run that also carries a build that actually failed is left alone.
- The README's Windows x64, macOS universal, and Linux x64 installer badges now show whether the latest main-branch build of each installer passed or failed, instead of a fixed platform label.
