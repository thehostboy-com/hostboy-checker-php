# Checker visual refinement goal

Paste this as a slash goal prompt:

```text
/goal Iteratively refine the PHP checker in this repository to match design-reference/checker-page-target.jpg. For each pass, load the checker in a browser and capture a desktop screenshot at 1280×853 plus a mobile screenshot at 390×844. Compare the desktop capture with the reference using FFmpeg SSIM and a difference/overlay image; use the visual mismatch to choose the next concrete layout, typography, spacing, color, or asset change. Repeat screenshot → compare → refine until the main geometry and brand treatment closely match, then confirm mobile remains clear. Preserve checker configuration, form/auto modes, rate limits, reporting, and escaping. Use imagegen for new artwork, separating illustrations into transparent assets when useful. Keep the reference and generated assets in the repo. Obtain a fresh independent review before completion. Do not publish the main website.
```

## Reference

`design-reference/checker-page-target.jpg` is the supplied checker mockup. The companion transparent mascot artwork is `assets/hostboy-checker-mascot.png`.
