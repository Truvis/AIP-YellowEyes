# The name: how Yelloweye was picked and what was checked

2026-12-05. The name is **Yelloweye**, picked by the owner of the repository. This file is the record
behind the pick, so that a later change of mind starts from checked ground.

## How it got here

1. **cmdwatch**, the working name until kit v8, is taken twice, both times by a tool that watches commands: a FreeBSD
   port `sysutils/cmdwatch` and a PyPI package `cmdwatch`. Neither is a sensor, and neither collides on a
   Linux host; the repository name and any later package name would. [From the record of the first round,
   checked earlier the same day against https://www.freshports.org/sysutils/cmdwatch and
   https://pypi.org/pypi/cmdwatch/json; not asked again for this file.]
2. **Coastwatcher** was the first proposal, with a full logo set of its own
   (`coastwatcher-branding-v1.zip`). The owner then asked for a name that says telemetry, Linux, penguin
   and operating system. Coastwatcher is shelved; its record stays with its own set.
3. **Four penguin names** were shown as rough marks. The owner picked Yelloweye.
4. **Kit v9** carried the name through the code the same day: `cmdwatchd` became `yelloweyed`, `cw-kern`
   became `ye-kern`, and so on (`../REVIEW-V9.md`).

## The four

Registries are PyPI, npm and crates.io, asked directly (`name-check/`). "Free" means no package of
exactly that name on that day.

| Name | What it is | Why it would fit | Registries |
|---|---|---|---|
| **Yelloweye** | The yellow-eyed penguin, hoiho, *Megadyptes antipodes*: a New Zealand penguin with yellow eyes and a band of yellow feathers around them (sources 1 to 3). | A penguin for Linux and an eye for a sensor that only watches. The mark draws itself, and its one colour is the name. | Free on all three. So are `yellow-eye`, `yellow_eye`, `yelloweyed`, `hoiho` and `megadyptes`. |
| Chinstrap | A penguin named for the thin strap of black feathers under its chin (source 5). On the nest it sleeps in naps of about four seconds, more than 10,000 of them a day, and so stays on watch over its eggs (sources 4 and 5). | The watcher that never fully sleeps is the best story of the four. | Taken on all three: a Tezos developer tool on PyPI, a template compiler on npm, a constraint solver on crates.io. |
| Logfloe | A made-up word: log, and floe, a sheet of floating ice. | Says logs and says ice, and nobody else has it. | Free on all three. |
| Tailcoat | What a penguin appears to wear. | Easy to say, a penguin without the word penguin, and "tail" for the tail of a log. | Free on all three. |

Chinstrap was the recommendation on meaning; its name is taken everywhere that was asked. Of the three
free names, Yelloweye is the only one that names a real animal and gives the logo something to show.

## What speaks for Yelloweye, and what against

For:

- It says two of the four things asked for in one word, penguin and watching, and it implies the third:
  the penguin is the animal of Linux.
- It was free on every registry asked, in every spelling tried.
- No software, security tool or repository of that name came up in four web searches (listed below).

Against:

- The bare word belongs to a fish. In a plain search for "yelloweye" almost every result is the
  yelloweye rockfish, *Sebastes ruberrimus* (source 6), and Wikipedia's page for the word lists that
  fish, a mullet and an eye disease, and no penguin (source 7). Someone who searches for the project will
  need a second word: "yelloweye sensor", "yelloweye linux".
- The bird is written "yellow-eyed", with a hyphen and a d. The name drops both. That is how names are
  made, and it is also why the word lands on the fish.
- The species is endangered. A project that carries its name should take care not to look like it speaks
  for the bird (see "About the bird" in `README.md`).
- It does not shorten well. The identifiers of the code need a prefix of two or three letters, and
  `ye` (`ye-kern`, `ye_abi.h`, `YE_*`) says less than the old `cw` said about commands and watching.

## Considered in the same round and set aside

From the registry output in `name-check/registries-2026-12-05.txt`.

| Names | Why set aside |
|---|---|
| Rookery, Waddle, Skua, Razorbill, Toboggan | Each taken on all three registries. |
| Floe, Dovekie | Each taken on PyPI and npm. |
| Icecore | Taken on PyPI. |
| Trackway, Snowtrack, Polynya | Each taken on npm. |
| Divelog, Adare, Lockroy, Pengwatch, Icestation, Datafloe, Pengtrail, Icetrail, Winterover, Littleblue, Countershade, Linsight, Icepost, Penguinpost, Sentryguin, Pengscope, Floewatch | Free on the three registries. Set aside on sound or on fit before the four above were drawn; none was looked into further. |

## What was checked, and what was not

Checked on 2026-12-05:

- PyPI, npm and crates.io for every name above, with `name-check/regcheck.sh`, at 22:35 UTC. The output
  is in `name-check/registries-2026-12-05.txt`. Run the script again before the name goes on a package: a
  name that is free today can be taken tomorrow.
- Ubuntu 24.04 package names (`name-check/ubuntu-names-2026-12-05.txt`): no package is called `yelloweye`,
  `yellow-eye`, `yelloweyed`, `hoiho` or `megadyptes`.
- Four web searches: `yelloweye`, `yelloweye software`, `"yelloweye" github security monitoring tool`
  and `github.com "yelloweye" repository`. The first returned the fish. The other three returned nothing
  named Yelloweye at all. That shows what a search engine ranks first, not everything that exists.

Not checked:

- RubyGems: the machine this was run on has a proxy that refuses rubygems.org. Homebrew, Debian, Arch
  and the AUR, Docker Hub and Go modules were not asked.
- GitHub's own search for repositories of that name. It needs an account, and the machine had none
  linked. A repository name only has to be free under its owner.
- Domain names.
- Trademarks. No trademark search was made. Before the name goes on anything sold, that is a job for
  whoever advises on such things.

## Sources

1. Department of Conservation (New Zealand), "Yellow-eyed penguin/hoiho":
   https://www.doc.govt.nz/nature/native-animals/birds/birds-a-z/penguins/yellow-eyed-penguin-hoiho/
2. New Zealand Birds Online, "Yellow-eyed penguin | Hoiho":
   https://nzbirdsonline.org.nz/species/yellow-eyed-penguin
3. Department of Conservation (New Zealand), "Yellow-eyed penguin: UrbanNature in Dunedin":
   https://www.doc.govt.nz/our-work/urbannature/dunedin/yellow-eyed-penguin/
4. Max Planck Society, "Penguins obtain large quantities of sleep via seconds-long microsleeps", on a
   study published in Science on 30 November 2023:
   https://www.mpg.de/21169426/1127-orni-penguins-nesting-in-a-dangerous-environment-obtain-large-quantities-of-sleep-via-seconds-long-microsleeps-154562-x
5. Scientific American, "Nesting Penguins Take More Than 10,000 Mini Naps Every Day":
   https://www.scientificamerican.com/article/penguins-take-more-than-10-000-mini-naps-every-day/
6. NOAA Fisheries, "Yelloweye Rockfish": https://www.fisheries.noaa.gov/species/yelloweye-rockfish
7. Wikipedia, "Yelloweye": https://en.wikipedia.org/wiki/Yelloweye
