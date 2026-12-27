# Tutorial lifecycle and startup process audit

## Findings

- The tutorial overlay creates no `QThread`, `QRunnable`, or `QThreadPool`.
  Its only overlay-owned scheduled work is `_recalc_timer`, a single-shot
  `QTimer` parented to the overlay. Teardown stops it, removes event filters
  and signal connections, hides the overlay, and schedules `deleteLater()`.
  There is no tutorial `wait()`, `join()`, or `sleep()`.
- Closing the tutorial did synchronously restore the real vault page.
  `VaultDemoAdapter.deactivate()` called `VaultPage.exit_demo_mode()`, which
  called `refresh()` and read the complete real-vault entry set, then
  constructed every `QTableWidgetItem` before returning to Qt. This work was
  on the GUI thread; for a 6,000-entry synthetic vault one observed close took
  **128.8 ms**.
- Closing the application with an unlocked test vault also synchronously ran
  KeePass save,   HMAC verification, and automatic backup from `MainWindow.closeEvent`.
  Before this change, one instrumented run took **789.1 ms**. Two fixed sleeps
  in the save/close path contributed 100 ms and 200 ms; source-level
  instrumentation confirmed both were executed. After their removal, an
  instrumented run took **447.4 ms**, with no `KeepassManager` sleeps observed.
  Both runs used disposable test vaults, but the after run used test-only
  in-memory secret storage, so this is not a controlled before/after
  comparison. Timings are single-run measurements, not a platform-wide
  guarantee.

## Changes

- The active real-vault entry list is retained by reference while the
  in-memory-only demo vault is shown. Tutorial cancellation/completion reuses
  that in-memory snapshot instead of synchronously querying KeePass again.
  The snapshot is released on deactivation or sensitive-data cleanup.
- Restoring the page after a tutorial now adds table rows in batches of 100
  through a page-owned 1 ms `QTimer`. Each callback returns to Qt's event loop
  before the next batch; a newer refresh or page cleanup stops and clears the
  pending render. The 6,000-entry cancellation test repeats open/cancel ten
  times, checks the overlay is deleted and that the table eventually restores
  all rows. Median cancellation callback time: **4.0 ms** in the measured run.
- Switching pages, restarting a tutorial, locking, or exiting no longer
  restores and re-renders the page that is about to be hidden or destroyed.
  Its next normal display performs its usual refresh.
- Removed the fixed 100 ms delay after the synchronous PyKeePass save and the
  fixed 200 ms delay after the HMAC save/verification. Correctness is still
  checked by file existence, HMAC creation, and `_verify_database_integrity()`;
  automatic backups and authentication/session cleanup remain enabled.
- Added per-page construction timings. In one focused Qt test process,
  main-window UI construction (chrome plus pages) was 177 ms; measured page
  constructors summed to 135 ms. The slowest page was Security at 47 ms.
  Main-window preference application was 93 ms and translation 25 ms. These
  in-process measurements differ from a cold executable startup benchmark.
  Lazy page creation was not introduced: the measured constructors are not
  individually dominant, and current tutorial targets rely on page widgets
  already existing.

## Process audit

- Source inspection found one application `subprocess.run()` call:
  `core.environment_inspector.windows_adapter.run_powershell()`. It is only
  reached when the user explicitly requests the Environment Inspector and
  uses `CREATE_NO_WINDOW`. Tutorial code starts no processes.
- `webbrowser.open()` is only called by explicit link activation; it is not a
  startup action.
- With the current frozen `onedir` executable, isolated user-data directory,
  and temporary working directory, an 8-second `psutil` descendant poll
  observed **zero child processes**. The poll interval was 3 ms; a very short
  process could escape polling.
- Windows Performance Recorder could not enable its system profiling policy
  under the current non-administrator account (`0xc5585011`). A WMI
  process-start subscription also returned access denied. Therefore this
  environment could not provide ETW/Process Monitor-grade attribution of a
  transient console window. No process names or arguments were captured
  because no descendants were observed.

The previous startup `icacls` subprocess was removed in the earlier startup
performance fix. The only current application subprocess is the explicitly
requested Environment Inspector query, configured not to create a console.
If a terminal still flashes on another machine, collect a Process Monitor or
ETW trace there before attributing it to the application.

## Validation and limits

- **21 focused tests passed**, including the synthetic 6,000-row test, which
  exercises ten open/cancel cycles, deferred rendering, eventual row
  restoration, and timer/overlay cleanup.
- A separate close-during-tutorial test verifies the page-owned render timer is
  stopped during shutdown.
- An unlocked disposable KeePass vault test verifies closing still saves,
  locks the manager, and passes `_verify_database_integrity()` after removal
  of the arbitrary delays.
- Windows 10, Program Files installation, external Process Monitor tracing,
  Defender, and non-development hardware were not available for validation.
- The final PyInstaller `onedir` build completed, but its final GUI smoke test
  could not complete: initialization stopped at Windows Credential Manager
  `CredWrite` with `WinError 8` (“not enough memory resources”). Running the
  Python entry point with isolated temporary user data failed at the same
  Credential Manager write. No change was made to bypass secure storage.
  Consequently, the final executable's first-run GUI behavior remains
  unverified in this host environment.
