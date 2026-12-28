# Folder plugins, 23 December 2026

Cost of a WebAssembly plugin from a folder against the same logic built into
the gateway, and of this work for gateways without such plugins.

- One c7i.4xlarge Spot instance (Xeon Platinum 8488C). Gateway on CPU 2 with its sibling idle, load on 4 to 7, upstream on 8 and 9, over loopback
- Release builds without profile-guided optimization, so the figures do not compare with the published image
- 64 connections, HTTP/1.1, 60-second runs, order reversed on even rounds, a new gateway for each run
- `native` and `folder` check an API key against the same list and remove aliases of the header. The native twin exists only in a benchmark build
- `baseline-*` is main before the plugin work, `current-*` is this work without a plugin folder

## Reading the results

- The budget was less than 5% of requests per second and at most 15 MiB for one plugin on one gateway CPU. The result is 4.75% and 14.45 MiB. With four CPUs it is 5.49% and 15.02 MiB, slightly above
- In round 1 the native twin was about 4% slower than in the other rounds. Rounds 2 to 5 alone give losses between 4.5% and 5.3%
- About 15 MiB are used as soon as a plugin is loaded, also when no route uses it (`unused`)
- Gateways without a plugin folder keep their speed on `/open` and `/key`, lose 1.6% on `/full`, and use about 2.3 MiB more
- The body and `http-auth` rows have no native reference, so they do not show the cost of the plugin alone

Not measured: arm64, two hosts, the final image, TLS, HTTP/2, runs over one minute.


| Round | Variant | RPS | p99 ms | Idle MiB | End MiB |
|---|---|---:|---:|---:|---:|
| 1 | open | 44849 | 2.064 | 28.52 | 35.20 |
| 1 | unused | 44603 | 2.089 | 45.30 | 50.63 |
| 1 | native | 39348 | 2.359 | 28.64 | 36.57 |
| 1 | folder | 39094 | 2.351 | 45.40 | 50.73 |
| 1 | chain-native | 36226 | 2.569 | 29.57 | 37.77 |
| 1 | chain-folder | 34467 | 2.776 | 46.39 | 51.98 |
| 1 | request-1k | 33154 | 2.952 | 45.45 | 50.65 |
| 1 | request-64k | 16510 | 5.175 | 46.14 | 59.27 |
| 1 | response-1k | 31966 | 3.338 | 45.34 | 46.16 |
| 1 | response-64k | 9227 | 10.463 | 45.05 | 45.40 |
| 1 | http-auth | 20872 | 4.355 | 45.05 | 59.23 |
| 1 | baseline-open | 44502 | 2.071 | 23.25 | 30.86 |
| 1 | current-open | 44531 | 2.050 | 25.57 | 33.32 |
| 1 | baseline-key | 36632 | 2.554 | 23.11 | 32.33 |
| 1 | current-key | 36624 | 2.551 | 25.54 | 35.14 |
| 1 | baseline-full | 33376 | 2.923 | 23.30 | 36.46 |
| 1 | current-full | 32457 | 3.005 | 25.15 | 38.66 |
| 2 | current-full | 32958 | 3.028 | 25.05 | 38.46 |
| 2 | baseline-full | 33510 | 2.956 | 23.34 | 36.39 |
| 2 | current-key | 36729 | 2.528 | 25.21 | 34.49 |
| 2 | baseline-key | 36796 | 2.542 | 23.12 | 32.57 |
| 2 | current-open | 44713 | 2.069 | 24.21 | 31.85 |
| 2 | baseline-open | 44364 | 2.070 | 22.81 | 30.59 |
| 2 | http-auth | 20911 | 4.355 | 44.84 | 56.91 |
| 2 | response-64k | 9204 | 10.594 | 44.46 | 48.71 |
| 2 | response-1k | 31908 | 3.336 | 44.43 | 48.28 |
| 2 | request-64k | 16430 | 5.206 | 43.82 | 56.94 |
| 2 | request-1k | 33200 | 2.939 | 43.76 | 48.94 |
| 2 | chain-folder | 34636 | 2.762 | 44.66 | 50.54 |
| 2 | chain-native | 36355 | 2.598 | 27.95 | 36.53 |
| 2 | folder | 39169 | 2.368 | 43.89 | 49.08 |
| 2 | native | 41086 | 2.213 | 27.07 | 34.93 |
| 2 | unused | 44373 | 2.090 | 44.21 | 49.44 |
| 2 | open | 44406 | 2.075 | 26.04 | 33.76 |
| 3 | open | 44596 | 2.060 | 26.49 | 34.22 |
| 3 | unused | 44405 | 2.070 | 43.42 | 48.56 |
| 3 | native | 40916 | 2.226 | 26.93 | 34.87 |
| 3 | folder | 38760 | 2.379 | 44.21 | 49.37 |
| 3 | chain-native | 36145 | 2.608 | 27.31 | 36.24 |
| 3 | chain-folder | 34789 | 2.761 | 44.62 | 50.33 |
| 3 | request-1k | 33110 | 2.927 | 44.02 | 49.16 |
| 3 | request-64k | 16410 | 5.201 | 43.84 | 57.45 |
| 3 | response-1k | 31932 | 3.328 | 44.26 | 48.16 |
| 3 | response-64k | 9191 | 10.382 | 43.98 | 48.07 |
| 3 | http-auth | 20975 | 4.341 | 44.93 | 56.77 |
| 3 | baseline-open | 44405 | 2.050 | 23.35 | 31.01 |
| 3 | current-open | 44747 | 2.071 | 25.41 | 33.14 |
| 3 | baseline-key | 36789 | 2.525 | 23.24 | 32.62 |
| 3 | current-key | 36615 | 2.536 | 25.24 | 34.67 |
| 3 | baseline-full | 33406 | 2.937 | 23.09 | 36.25 |
| 3 | current-full | 32837 | 2.963 | 25.05 | 38.62 |
| 4 | current-full | 32863 | 2.981 | 25.50 | 38.90 |
| 4 | baseline-full | 33157 | 2.978 | 23.25 | 36.21 |
| 4 | current-key | 36752 | 2.546 | 25.71 | 35.22 |
| 4 | baseline-key | 36688 | 2.553 | 23.14 | 32.40 |
| 4 | current-open | 44608 | 2.060 | 25.29 | 33.08 |
| 4 | baseline-open | 44293 | 2.058 | 22.39 | 30.27 |
| 4 | http-auth | 20993 | 4.333 | 44.80 | 56.73 |
| 4 | response-64k | 9170 | 10.454 | 44.38 | 48.64 |
| 4 | response-1k | 32062 | 3.330 | 44.88 | 48.75 |
| 4 | request-64k | 16285 | 5.261 | 43.81 | 56.91 |
| 4 | request-1k | 33348 | 2.938 | 44.16 | 49.34 |
| 4 | chain-folder | 34449 | 2.768 | 44.96 | 50.68 |
| 4 | chain-native | 36177 | 2.646 | 27.61 | 36.01 |
| 4 | folder | 38975 | 2.387 | 44.77 | 49.84 |
| 4 | native | 40794 | 2.240 | 27.05 | 34.92 |
| 4 | unused | 44315 | 2.063 | 44.58 | 49.62 |
| 4 | open | 44651 | 2.053 | 26.83 | 34.47 |
| 5 | open | 44666 | 2.082 | 26.73 | 34.43 |
| 5 | unused | 44200 | 2.071 | 44.40 | 49.49 |
| 5 | native | 40964 | 2.218 | 26.98 | 34.84 |
| 5 | folder | 38966 | 2.359 | 43.93 | 49.16 |
| 5 | chain-native | 36020 | 2.597 | 27.28 | 36.03 |
| 5 | chain-folder | 34596 | 2.760 | 45.02 | 50.72 |
| 5 | request-1k | 33355 | 2.924 | 44.12 | 49.32 |
| 5 | request-64k | 16449 | 5.201 | 43.76 | 59.29 |
| 5 | response-1k | 31904 | 3.334 | 43.98 | 47.86 |
| 5 | response-64k | 9196 | 10.511 | 43.78 | 48.02 |
| 5 | http-auth | 21025 | 4.325 | 44.48 | 56.47 |
| 5 | baseline-open | 44369 | 2.067 | 23.43 | 31.10 |
| 5 | current-open | 44765 | 2.078 | 25.57 | 33.21 |
| 5 | baseline-key | 36940 | 2.524 | 23.13 | 32.42 |
| 5 | current-key | 36789 | 2.560 | 25.16 | 34.50 |
| 5 | baseline-full | 33404 | 2.942 | 23.08 | 36.46 |
| 5 | current-full | 32960 | 3.004 | 25.23 | 38.68 |
| Median | open | 44651 | 2.064 | 26.73 | 34.43 |
| Median | unused | 44373 | 2.071 | 44.40 | 49.49 |
| Median | native | 40916 | 2.226 | 27.05 | 34.92 |
| Median | folder | 38975 | 2.368 | 44.21 | 49.37 |
| Median | chain-native | 36177 | 2.598 | 27.61 | 36.24 |
| Median | chain-folder | 34596 | 2.762 | 44.96 | 50.68 |
| Median | request-1k | 33200 | 2.938 | 44.12 | 49.32 |
| Median | request-64k | 16430 | 5.201 | 43.82 | 57.45 |
| Median | response-1k | 31932 | 3.334 | 44.43 | 48.16 |
| Median | response-64k | 9196 | 10.463 | 44.38 | 48.07 |
| Median | http-auth | 20975 | 4.341 | 44.84 | 56.77 |
| Median | baseline-open | 44369 | 2.067 | 23.25 | 30.86 |
| Median | current-open | 44713 | 2.069 | 25.41 | 33.14 |
| Median | baseline-key | 36789 | 2.542 | 23.13 | 32.42 |
| Median | current-key | 36729 | 2.546 | 25.24 | 34.67 |
| Median | baseline-full | 33404 | 2.942 | 23.25 | 36.39 |
| Median | current-full | 32863 | 3.004 | 25.15 | 38.66 |

| Variant | Reference | RPS loss | Extra RSS |
|---|---|---:|---:|
| unused | open | 0.62% | 15.05 MiB |
| folder | native | 4.75% | 14.45 MiB |
| chain-folder | chain-native | 4.37% | 14.44 MiB |
| current-open | baseline-open | -0.78% | 2.29 MiB |
| current-key | baseline-key | 0.16% | 2.25 MiB |
| current-full | baseline-full | 1.62% | 2.27 MiB |

## Four gateway CPUs

| Round | Variant | RPS | p99 ms | Idle MiB | End MiB |
|---|---|---:|---:|---:|---:|
| 1 | native | 163784 | 0.580 | 27.59 | 39.37 |
| 1 | folder | 154918 | 0.628 | 44.60 | 53.74 |
| 2 | folder | 154715 | 0.612 | 44.49 | 53.86 |
| 2 | native | 163814 | 0.650 | 27.34 | 38.14 |
| 3 | native | 161976 | 0.589 | 27.48 | 38.72 |
| 3 | folder | 154797 | 0.630 | 44.54 | 53.25 |
| Median | native | 163784 | 0.589 | 27.48 | 38.72 |
| Median | folder | 154797 | 0.628 | 44.54 | 53.74 |

| Variant | Reference | RPS loss | Extra RSS |
|---|---|---:|---:|
| folder | native | 5.49% | 15.02 MiB |
