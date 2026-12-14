# scx_flow

## What

scx_flow is a knob-free latency score scheduler on sched_ext. Each LLC owns one kernel virtual deadline DSQ for shared tasks and each CPU owns one for pinned tasks, plus one fallback FIFO DSQ. Wakeups inherit scores between wakers and workers with log scale runtime compression, and long bursts cost more virtual time. Placement claims idle cores atomically (largest L3 for critical tasks > core group > LLC > node) with direct local dispatch on won idle CPUs and in place slice continuation. Each CPU splits a ten millisecond budget over the tasks waiting for it, with a boost for long frame runs, and a timer ends every slice on time whatever the tick rate. Urgent tasks shorten a peer's slice and interrupt its CPU when queued and again when due, and a thread that calls `sched_yield()` hands its CPU to a task due first. CPUs that recently ran a latency critical task are kept out of deep idle states. Active cores run at maximum frequency and idle cores decay to half on a timer. On hybrid processors, latency critical tasks prefer the fast cores and tasks that compute for long prefer the slow ones.

## Typical Use Cases

- Latency sensitive work, such as audio editing.
- Desktop use, such as gaming with browser tabs open.
- Batch work, such as compiling and rendering.

> [!TIP]
> Start scx_flow with `--helicoprion` to try the helicoprion mode. This mode is for research into whether it benefits users more than running without it. User feedback may be shared with other developers to help improve other schedulers and, where possible, the [helicoprion](https://github.com/Seafoam-Labs/helicoprion) benchmark itself.

## Capping the Clock

Games can push a laptop CPU to its thermal limit, where the firmware throttles it. `--max-freq <MHz>` lowers the highest clock of every CPU while scx_flow runs, which can keep the CPU out of throttling at nearly the same frame rate. On a Ryzen 7 6800H laptop with the performance profile, a 3600 MHz cap gave about 160 FPS on average and 121 FPS in the 1% lows at 26 W and 63°C. Without the cap the same game ran at 161 and 124 FPS at 55 W and 100°C. The 0.1% lows were lower with the cap, about 98 against 106 FPS.

Only `scaling_max_freq` is written. Boost, the governor, the EPP and the power profile are left as they are. The old values are written back when scx_flow exits, and a reboot clears the cap too. The flags are off by default and take plain whole numbers, so `3.6GHz` and `50%` are refused before anything is changed.

- `--max-freq <MHz>` caps every CPU at the same clock. On CPUs with fast and slow cores (P and E cores, big.LITTLE) the value is clamped to the maximum of each CPU, so a CPU that already runs at or below it is left alone. A value above the highest maximum or below the highest minimum is rejected, and the error shows the range.
- `--max-freq-percent <N>` caps each CPU at N% of its own maximum, from 1 to 99. It cannot be combined with `--max-freq`.
- `--restore-freq` is a one-off command that takes no other option, writes back the clock limits and idle state limits that a killed scx_flow left behind, and exits without starting the scheduler. If no clocks were saved, it raises the limit of every CPU to its own maximum. It refuses while another scx_flow that owns them is running.

```bash
sudo scx_flow --max-freq 3600
sudo scx_flow --helicoprion --max-freq-percent 75
sudo scx_flow --restore-freq
```

To pick a value, start a few hundred MHz below the all-core boost clock, then check the temperatures and the frame rate while playing. Go lower if the CPU still throttles, and higher if the frame rate drops.

If scx_flow was killed with `kill -9`, the next start writes the old values back too, unless another scx_flow that owns them is running.

## Limitations

- Hotplug reloads it.
- Linux 7.2 or newer is recommended.

## Credits

scx_flow is made possible by the support we received from the sched_ext community. Credit goes to the developers and contributors whose work inspired it and who helped with its development.
