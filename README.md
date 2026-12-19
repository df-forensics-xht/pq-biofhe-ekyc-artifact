# PQ-BioFHE: Privacy-Preserving Deepfake eKYC Forensics via Cancelable Biometrics and Lattice-FHE (Artifact)

Reproducible reference implementation of **PQ-BioFHE** featuring:
- **ISO/IEC 24745 Orthogonal Cancelable Projection** ($512 \rightarrow 128$-D QR orthonormal basis from `SHAKE256(k_case)`).
- **Genuine RLWE / CKKS Approximate Homomorphic Evaluation** over cyclotomic ring $\mathbb{Z}_Q[X]/(X^N+1)$ with exact negacyclic polynomial arithmetic, SIMD slot packing, depth-2 quadratic Deepfake scoring, and **40-bit IND-CPA^D Gaussian noise flooding**.
- **NIST FIPS 204 ML-DSA-65** post-quantum ISO/IEC 27037 device & evidence sealing (`3,465 B` manifest).
- **Full Pattern Recognition Evaluation**: Deepfake AUC, EER, decidability $d'$, Gomez-Barrero unlinkability $D_{\leftrightarrow}^{\text{sys}}$, and stolen-key template inversion resistance.

## Quick Start (Windows CMD)

```cmd
python scripts\prepare_datasets.py
python tests\run_eval_and_security.py
```

## Public Datasets Referenced

1. **FaceForensics++ (`FF++`):** Rössler et al., ICCV 2019, DOI: `10.1109/ICCV.2019.00009`.
2. **Celeb-DF (v2):** Li et al., CVPR 2020, DOI: `10.1109/CVPR42600.2020.00327`.
