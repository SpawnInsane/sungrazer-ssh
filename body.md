# Release notes
- The website's feature tour now shows the Command Dock in place of the retired Command Library pane, with an up-to-date Settings screenshot.
- A release build whose macOS installer job is cancelled before GitHub assigns it a hosted runner is now retried automatically, up to eight attempts, instead of waiting for a manual re-run; a build that actually failed is left failed.
