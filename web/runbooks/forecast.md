# Predicted to fail soon

## What it means

At the rate it has been rising, one of the device's measurements will reach its limit within the
rule's window:

- **disk full**: a disk's used space;
- **out of memory**: memory in use, rising without a restart freeing it (often a leak);
- **storage worn out**: the SSD, NVMe or eMMC's rated life used;
- **too hot**: a temperature sensor heading for 90 °C.

Nothing has failed yet. The forecast is a straight line through the recent history, so it moves if
the rate changes.

## Already done automatically (L0)

- The forecast ignores short spikes, and starts again after a cleanup or restart, so it describes
  what the device is doing now.
- The alert resolves by itself when the trend stops (space freed, a program restarted).

## First checks (L1, support)

1. Open the device's **Health** tab: the forecast shows the level now, the rate and how much
   history it is based on. A forecast from a few days of data is less certain than one from two
   weeks.
2. Open **History** for that check to see the shape: a steady climb, or a jump that will level off.
3. Disk: look for growing logs, caches or recordings (**Logs** shows the journal; your application's
   log files if they are listed in `log_files`).

## Fixes (L2, operator)

- Disk: remove or rotate what grows (log rotation, cache limits), or move data elsewhere.
- Memory: restart the program that grows, and report it to its developers with the history chart.
- Storage wear: plan a replacement before the date; replacing a device with **Replace** and
  restoring its snapshot brings the spare to the same software.
- Temperature: check fans, vents and dust, and where the device is placed.

## Escalate (L3, engineering) when

- The growth is your own application's (a leak, a log that is never rotated).
- Many devices on the same release show the same trend: compare the check across the fleet in
  **History**.

## Outside help (L4)

- The hardware supplier, for storage wearing out much faster than its rated life.
