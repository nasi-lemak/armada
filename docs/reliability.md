# Reliability

What Armada does when things break, and how that is known. Everything here runs in software: test
servers and agents, injected faults, real processes that are killed, small file systems that are
filled up. **None of it has been shown on real devices with real power cuts yet**; that is what the
[pilot](pilot.md) is for.

## Rules

- **Never "done" when it isn't known.** An outcome that can't be told is shown as that: an update
  with a lost device is *unknown*, an interrupted bulk operation lists the devices it can't vouch
  for, an action cut off by a restart says so.
- **Doing it twice is safe.** Every message from a device can arrive twice, late or in the wrong
  order. Requests that change many devices carry an ID, so asking again gets the first answer.
- **Written down first.** Agent and server record what they are about to do before they do it, on
  disk, not only in the system's cache.
- **Devices aren't blamed for the server.** After the server was away, devices get time to reconnect.

## What was tested

| What breaks | What happens | Evidence |
|---|---|---|
| Install or upgrade interrupted | Goes on or rolls back at the next start; the old version keeps working | `TestInstallFailpoints`, `TestAgentStoppedDuringUpdate`, `TestRebootFailpoints`; upgrade and rollback of the server between releases in CI |
| Power cut at a write | Changes are acknowledged after they are on disk; torn files are detected and rebuilt | `TestAnswersWaitForTheDisk`, `TestRotatedKeyWaitsForTheDisk`, `TestBacklogFile`; failpoints at each step of the agent's installs |
| Server crashes during rollouts | Rollout goes on after the restart, nobody updated twice or forgotten | `TestFleetSurvivesChaos`: a real server killed at random, weekly with 20 new random seeds |
| Agent crashes during install, rollback, self-update | Finishes, or goes back to the version that worked | `TestSelfUpdateFailpoints`, `TestSelfUpdateSwapFailpoints`, `TestInstallFailpoints` |
| Loss, latency, broken downloads, proxies that answer for the server | Downloads resume where they stopped; answers that aren't the server's are ignored | `TestDownloadBreaksOff`, `TestDownloadGetsNowhere`, `TestResultsSurviveImpostors`, chaos test |
| Duplicate, late, reordered messages | Ignored or answered as before | `TestEnrollmentAttemptRepeated`, `TestActionDuplicateDeliveryRunsOnce`, `TestActionLostResponseRedelivered`, chaos test |
| Disk full, read-only, damaged | Refused with the reason, shown on the overview, goes on by itself afterwards. A server doesn't start on a read-only disk, and says so | `TestServerDiskFull`, `TestDownloadFillsTheDisk`, `TestOwnStorageCheck`; by hand on small and read-only tmpfs mounts |
| Database locked or transaction interrupted | Waits 5 s, then refuses with the reason; nothing half done. A second server on the same data doesn't start | `TestDatabaseLockedByAnother`, `TestTwoWritersTakeTurns`, `TestSecondServerIsRefused` |
| Wrong clocks | Health check on the device, times corrected, windows by the server's time; a jump of the server's own clock is noticed | `TestDeviceClockIsOff`, `TestClockOff`, `TestServerClockSetBack`; time zones: `windows_test.go` |
| Expired certificates and credentials | The agent sends nothing over an expired certificate, keeps its readings, recovers after the renewal, and reports why it was away | `TestServerCertificateExpires`, `TestServingCertReloads`, `TestDeviceKeyRotation`, `TestManagedCertVerifyFailureRollsBack` |
| Backup or restore interrupted | An unfinished restore is refused at the next start until it is run again | `TestRestoreInterrupted`, `TestLeftoversAreRemoved`, `TestMissingServerKeyIsRefused` |
| A device is away for weeks | Old actions expire, a week of readings is filled in, the absence is on record | `TestDeviceAwayForWeeks`, `TestBacklogFillsHistory` |
| Everybody comes back at once | See below | `tools/loadtest -outage` |
| A bulk operation fails in part | Failed devices are listed apart from skipped ones, the rest go on; survives a crash or a closed browser | `TestBulkPartlyFails`, `TestBulkInterrupted`, `TestBulkSentAgain`, `TestBulkRequesterLeaves`, `TestScheduledRunInterrupted` |
| Two administrators change the same thing | The second to save is told, and nothing is overwritten | `TestEditsDontOverwrite`, `TestConcurrentDeploymentOps` |
| OS package update fails or is interrupted | Reported with the output; the next run repairs the package database first | `TestOSUpdateOutcomes`, `TestOSUpdateTimeout`, `TestOSUpdateApt` |
| A device vanishes right after a successful install | It counts as gone, not as fine: the rollout doesn't go to the next stage while half of the updated devices are offline | `TestContactGate`, `TestRolloutNeedsSecondPerson` |

## A whole fleet reconnecting

The server is killed, stays away, and comes back to devices that each bring the readings they kept.
Measured on 4 shared vCPUs with a 30 s check-in interval:

| Devices | Back | All reconnected after | Slowest 1% of check-ins | Failed | Memory |
|---|---|---|---|---|---|
| 2,000 | on their own retry timers | 31 s | 4 ms | 0 | 53 MB |
| 2,000 | all in the same second | 2.3 s | 0.7 s | 0 | 100 MB |
| 10,000 | on their own retry timers | 64 s | 70 ms | 0 | 127 MB |
| 10,000 | all in the same second | 8.4 s | 7 s | 0 | 732 MB |

No device was reported offline and no alert was sent in any of them. The load came from the same
machine, without TLS and without a slow network.

```bash
go run ./tools/loadtest -devices 10000 -outage 45s
```

## Known limits

- Disks that lie about having written, and flash that wears out, can't be simulated here.
- A device whose clock was wrong *and then set* while it was cut off reports the earlier readings
  with the wrong times.
- Android keeps to its own clock for maintenance windows.
- After a crash, changes such as labels in an interrupted bulk operation are listed as not known
  for every device, also those that got them. Running the operation again is safe.
