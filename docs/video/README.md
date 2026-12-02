# Demo video

`QSplintNX_demo.mp4` is the submission video, also on YouTube at
<https://youtu.be/SMQTJ3qNGR0>: 2:55, 1920x1080 at 30 fps, H.264
with AAC audio, narrated in English by the author. `QSplintNX_demo.en.srt` has
the same subtitles that are burned into the picture, for players that want them
as a separate track. The background music is original: `make_music.py`
synthesises it from scratch with numpy and scipy, and `python3 make_music.py
bed.wav 174.9` writes the track again.

## Recordings

The terminal scenes in the video are rendered from these files.
They are the QNX 8.0 serial console of a QEMU/KVM guest, recorded byte by byte
on 1 December 2026 from the image the codelab builds, with nothing edited.

| File | What it is |
| --- | --- |
| `console.cast` | The guest console as asciicast v2: every byte QEMU printed (`"o"`) and every keystroke sent (`"i"`), with its time in seconds. |
| `uart.cast` | What reached the host side of the second UART (`ser2.out`) on the same clock. This is the far end of `/dev/ser2` in the stock-driver scene. |
| `markers.json` | When each scene starts and ends on that clock. |
| `QSplintNX_demo.mp4` | The finished video. |
| `QSplintNX_demo.en.srt` | Its subtitles. |
| `make_music.py` | Generator for the background music. |
| `record_demo.py` | The recorder: it boots the VM under a pty, types the commands at a human pace, writes the casts, and checks at the end that the patch loaded, the exploit was blocked, the stock-driver demo passed and the rollback was refused. |

Replay the session with [asciinema](https://asciinema.org/):

    asciinema play docs/video/console.cast

The session covers boot, setup, `SECPOL=1 CLEAR=1 PACE=3 ./run_demo.sh`,
`CLEAR=1 PACE=3 ./run_stockdrv.sh` and the integrity checks from codelab step 15.
`CLEAR` and `PACE` only clear the screen and pause between steps.

## What the video changes

The text on screen is the recorded text. The video edits time and adds
presentation:

- idle gaps longer than about 3 s are shortened, and some frames are held a
  little longer so each line of narration finishes over the output it describes;
- in the stock-driver scene, steps 5 and 6 (`stty` and the counters) are cut;
- the integrity scene plays 1.4 times faster than recorded;
- known tokens are coloured, and callouts and subtitles are drawn on top.

Boot and setup, and steps 9 and the summary of `run_demo.sh`, are in the
recording but not in the video.

## A failed take

An earlier recording on the same image failed at the live reload: `splintctl`
could not resolve a relative path under secpol (`getcwd: Operation not
permitted`), so the patch was not loaded and the exploit crashed the driver a
second time. The cause and the fix are in `docs/qemu-validation.md`, under
"Develop mode versus secure mode". These files are the take recorded after the
fix. In it, step 5 still prints a `Permission denied` warning from `splintctl`'s
own check of the rules file, for the same missing grant; `splintd` reads the
file itself and the patch loads.
