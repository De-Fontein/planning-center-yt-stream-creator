# Fontein Live privacy policy

Effective 12 December 2026

Fontein Live is a browser userscript that creates YouTube live streams from service plans in Planning Center Services. It runs only in your own browser. It has no server, no analytics and no tracking. The developers never receive, see or store any of your data, and nothing is sold or shared.

## Data from your Google account (YouTube)

Fontein Live uses the YouTube Data API with the scope `https://www.googleapis.com/auth/youtube`. It uses this access only when you press **New Stream**, and only to:

- create a scheduled live broadcast, with its title, description and start time taken from the service plan;
- set the thumbnail of that broadcast;
- add that broadcast to playlists on your channel.

It does not read, change or delete your other videos, comments, subscribers, analytics or any other account data.

## Data from Planning Center Services

On the service plan you have open, Fontein Live reads the plan's title, date and time, notes, songs and their tags, and attachments, using your own Planning Center session. It downloads the plan's thumbnail image to upload it to YouTube. It keeps none of this after the page closes.

## What is stored, and where

- The **OAuth client ID** you paste in once.
- The **Google access token and its expiry time**. Google access tokens expire after about one hour; Fontein Live never receives a refresh token.

Both are kept only in your userscript manager's storage in your own browser. The token is sent only to Google, with each YouTube API call. To delete them, remove the userscript or clear its stored values.

## Where data goes

Only to Google (`accounts.google.com`, `www.googleapis.com`) and Planning Center (`api.planningcenteronline.com`, `services.planningcenteronline.com`, `images.planningcenterusercontent.com`). Nothing goes to the developers or anyone else.

## Google API Services User Data Policy

Fontein Live's use and transfer to any other app of information received from Google APIs will adhere to the [Google API Services User Data Policy](https://developers.google.com/terms/api-services-user-data-policy), including the Limited Use requirements. Data from Google APIs is not used for advertising, not sold, not used to train AI models, and not read by people.

## YouTube API Services

Fontein Live uses YouTube API Services. By using it you agree to the [YouTube Terms of Service](https://www.youtube.com/t/terms). See also the [Google Privacy Policy](https://policies.google.com/privacy).

## Revoking access

Remove Fontein Live's access at any time on [security.google.com/settings/security/permissions](https://security.google.com/settings/security/permissions).

## Changes

Changes are published on this page with a new effective date; the full history is in the [repository](https://github.com/De-Fontein/planning-center-yt-stream-creator/commits/main/docs/privacy.md).

## Contact

Baptistengemeente De Fontein, beheer@kerkdefontein.nl, or an issue on [GitHub](https://github.com/De-Fontein/planning-center-yt-stream-creator/issues).
