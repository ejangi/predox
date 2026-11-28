# 04 — Visual, Biometric, File Metadata & Fitness App Exposure

**Objective:** Uncover non-text exposure pathways—reused avatars, indexed photographs via facial recognition, embedded EXIF/document metadata, visual geolocation clues, and GPS-tracked fitness routes.

**Seed Inputs (`PII/ME.md`):** Primary profile avatars, 2–3 clear recent front-facing photos (stored locally), public documents found in Tactic 01, fitness app handles.

**Mode:** Bundled OSINT Docker container (`exiftool`, `mat2`) for offline metadata; sterile browser for image/face searches and app privacy audits.

**Output Target:** `discovery/YYYY-MM-DD-04-visual-metadata.md` (gitignored)

---

## 1. Reverse Image Search (Avatar Linkage)

Test your primary profile photos and avatars on standard reverse-image engines to verify whether a reused avatar bridges a real-name account (e.g., LinkedIn) to a pseudonymous forum or gaming account:

- **TinEye** (`https://tineye.com`)
- **Google Images / Lens**
- **InVID-WeVerify** (for video keyframes and image verification)

---

## 2. Commercial Facial Recognition Audit

Unlike reverse-image search, biometric face engines compute a facial fingerprint and find *completely different* photos of you across event galleries, conference videos, blogs, and old profiles.

Audit 2–3 clear, recent, front-facing photos across:
- **PimEyes** (`https://pimeyes.com`)
- **FaceCheck.ID** (`https://facecheck.id`)
- **Lenso.ai** (`https://lenso.ai`)
- **Protevio** (`https://protevio.com`)

> [!IMPORTANT]
> **Capture hosting URLs before opting out:** Screenshot and record every unexpected source URL first. Opting out of a face search engine only de-lists your face from that search engine—it does **not** remove the underlying image from the hosting website.

---

## 3. Image EXIF & Document Metadata Inspection (Local Only)

Never upload personal documents or unstripped photos to online metadata viewers. Download your own public images, PDFs, DOCX files, and spreadsheets (from Tactic 01 and your personal website) into a local folder under `discovery/` and inspect them offline:

```bash
# Inspect all metadata in a downloaded file or directory
docker compose exec -T osint exiftool -a -u -g1 /workspace/discovery/downloaded-files/

# Check specifically for GPS, author, creator, and local path leaks
docker compose exec -T osint exiftool -GPSPosition -Author -Creator -LastModifiedBy -Software -Directory /workspace/discovery/downloaded-files/
```

On Windows, **FOCA** can bulk-audit metadata across public documents hosted on an owned domain.

### High-Risk Metadata Targets
- **Images:** GPS coordinates, capture timestamps, camera/phone serials. Note that while Facebook, Instagram, and X strip EXIF from public views (some retain geotags/upload IPs inside private archives), **Flickr**, **Tumblr**, **Google Photos** (original shares), **self-hosted websites**, and direct attachments often preserve raw EXIF.
- **Documents (PDF/DOCX/XLSX/PPTX):** Author full name, local computer username (`C:\Users\FirstName\...`), email addresses, software versions, edit history, and internal organization paths.

---

## 4. Visual Geolocation Review

Inspect your public photos and videos as an investigator (or multimodal AI model) would:
- Backgrounds showing house numbers, street signs, licence plates, distinctive architecture, or window views
- Reflections in glass, mirrors, or sunglasses
- Workplace lanyards, badges, whiteboards, or visible monitor screens
- Real-time posting from home, work, or travel stops (which exposes routines and empty-house windows)

---

## 5. Fitness & Location-Tracking Apps (e.g., Strava)

Fitness apps routinely expose home addresses, workplaces, daily schedules, holiday absences, and training partners because new accounts often default to **"Everyone"** for profiles, activities, group activities, and mentions.

Audit checklist (Strava example—apply equivalent checks to Garmin Connect, Komoot, AllTrails, etc.):
- Check whether profile, past activities, segment leaderboards, and Flyby records are publicly visible.
- **Privacy Zone caveat:** Repeated routes exiting a standard start/end privacy radius can still be analyzed to pinpoint a hidden home location with high accuracy (~85% in published research).
- **Non-retroactive settings trap:** Changing default privacy toggles does not hide past workouts. Verify historical visibility under *Settings → Privacy Controls → Edit Past Activities* (prefer *Hide All Maps*) and disable *Aggregated Data Usage* (Global Heatmap).
