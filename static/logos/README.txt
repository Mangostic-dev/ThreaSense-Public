ThreaSense report logos
=======================

threasense.png
    ThreaSense application mark, used by the web UI and the PDF cover.
    The public repository ships only the generic ThreaSense mark.

dilg.png
    Department of the Interior and Local Government seal, transparent PNG.
    Source: Wikimedia Commons, "Department of the Interior and Local
    Government (DILG) Seal - Logo.svg".

Barangay seal
-------------
The public repository ships a neutral gray placeholder (`barangay.png` and
`barangay_seal.png`). It is not an official seal and is meant to be replaced.

To use your own:

1. Save the seal as `barangay.png` in this folder (used by templates that
   display it).
2. Save a transparent, trimmed copy as `barangay_seal.png` (used on the PDF
   cover). Remove the flat background and crop to the circular seal so it sits
   cleanly on the navy header.

The report generation code skips missing seal files, so the application still
runs if you delete them.
