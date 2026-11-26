# IEEE Conference Paper

`ieee_paper.tex` is an IEEEtran conference-class, two-column manuscript. The accompanying PDF is `sbom_container_pilot_paper_ieee.pdf`. Replace the author placeholder and check the target conference's instructions before submission.

## Data and figures

`accuracy_by_image.csv` archives the present-state comparison metrics for nine pinned images and three tools (27 image-tool rows). `raw_component_counts.csv` contains the first-run CycloneDX record counts used in the descriptive output-size figure. These CSV files let you regenerate all four graphs without the local experiment artifacts.

From the repository root:

```sh
python3 paper/make_figures.py
```

To refresh metrics from the latest experiment artifacts, run `python3 scripts/compare_sboms.py --truth-state present`, then copy the resulting `artifacts/reports/present/accuracy_by_image.csv` into this directory before rebuilding figures and the manuscript. Refresh `raw_component_counts.csv` separately if the experiment corpus changes.

## Compile PDF

From `paper/`, run two LaTeX passes:

```sh
pdflatex ieee_paper.tex
pdflatex ieee_paper.tex
```

The paper reports a small, single-architecture pilot. In particular, the Juice Shop image has a pinned digest but its source release was not independently verified, so it is excluded from the strongest ground-truth interpretation.
