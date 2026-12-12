# Fontein Live

<img src="logo.svg" alt="Fontein Live logo" width="96">

From church service plan to scheduled YouTube live stream, in one click.

Fontein Live is a free, open-source browser userscript made by the tech team of Baptistengemeente De Fontein. It adds a **New Stream** button to service plans in Planning Center Services. One click creates a scheduled YouTube live stream for that service, with its title, description, start time and thumbnail filled in from the plan.

## What it does

- Reads the open service plan in Planning Center Services: its title, date and time, notes (such as preacher and theme), songs and the plan's thumbnail image.
- Creates a scheduled live broadcast on your YouTube channel with that information.
- Uploads the plan's image as the broadcast thumbnail and adds the broadcast to the playlists set in the script.

## Why it asks for access to your YouTube account

The first time you press **New Stream**, Google asks you to let Fontein Live manage your YouTube account (the `youtube` scope). It needs this to create the live broadcast, set its thumbnail and add it to a playlist. It does nothing else with your account, and only acts when you press the button. See the [privacy policy](privacy.md).

## How to use it

1. Install a userscript manager such as [Violentmonkey](https://violentmonkey.github.io/get-it/).
2. Install the script from [Greasy Fork](https://greasyfork.org/en/scripts/530744-planningcenter-youtube-integration).
3. Open a service plan in Planning Center Services and press **New Stream**.
4. Paste your team's OAuth client ID, sign in with Google and choose the YouTube channel.

Source code and setup guide: [GitHub](https://github.com/De-Fontein/planning-center-yt-stream-creator).

## Contact

beheer@kerkdefontein.nl, or open an issue on [GitHub](https://github.com/De-Fontein/planning-center-yt-stream-creator/issues).

---

Fontein Live is not affiliated with, endorsed or sponsored by Google, YouTube or Planning Center. YouTube is a trademark of Google LLC. Planning Center is a trademark of its owner.
