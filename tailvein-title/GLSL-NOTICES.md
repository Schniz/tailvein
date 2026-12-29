# GLSL notices for `tailvein-title/coat.blood`

`tailvein-title/coat.blood` adapts procedural shading and volume routines from
[gokayfem/glsl-studies](https://github.com/gokayfem/glsl-studies). The upstream
project is licensed under the MIT License. The Blood implementation is a
re-expression of the methods for Bloodshot, not a verbatim copy.

## Adapted files

| Upstream file | Code adapted into `coat.blood` |
|---|---|
| [`fur/lib/08_sea_otter_coat.glsl`](https://github.com/gokayfem/glsl-studies/blob/main/fur/lib/08_sea_otter_coat.glsl) | Layered plush/guard coat sampling, clumped tuft and meniscus fields, fine tapered fibre cells, `fibrePigment`, `gaussLobe`, and the Marschner `R` / `TT` / `TRT` fibre shading with dry-to-wet roughness split (`pelage`). |
| [`fur/lib/04_red_fox_brush.glsl`](https://github.com/gokayfem/glsl-studies/blob/main/fur/lib/04_red_fox_brush.glsl) | Lock spans and root-to-tip age, bent lock lanes, adjacent-cell fine hair interpolation, underfur/guard separation, cover/reach falloff, and directional fibre gloss (`pelage`). |
| [`volumes/lib/02_self_shadowed_plume.glsl`](https://github.com/gokayfem/glsl-studies/blob/main/volumes/lib/02_self_shadowed_plume.glsl) | Rising plume shape, bending axis, widening section, rolled domain warp, billow edge, and smoke albedo/ambient/sky palette (`plume`, `plumeRaw`). |
| [`volumes/lib/01_backlit_cumulus.glsl`](https://github.com/gokayfem/glsl-studies/blob/main/volumes/lib/01_backlit_cumulus.glsl) | Three-lobe ellipsoid union (body, tower, cauliflower), time-scrolled domain warp, billow density, and cumulus albedo/ambient/sky palette (`plume`, `plumeRaw`). |

Upstream attribution records: [`credit.md`](https://github.com/gokayfem/glsl-studies/blob/main/credit.md)
and [`THIRD_PARTY_NOTICES.md`](https://github.com/gokayfem/glsl-studies/blob/main/THIRD_PARTY_NOTICES.md).

## Additional notices carried by the adapted code

- **Hash functions** (`coatHash12`, `coatHash13`, `coatHash33`): adapted from
  David Hoskins, "Hash without Sine" (MIT), as used by the gokayfem fur studies.
  Source: <https://www.shadertoy.com/view/4djSRW>.
- **Fibre scattering**: Marschner, Jensen, Cammarano, Worley and Hanrahan,
  "Light Scattering from Human Hair Fibers", ACM TOG, 2003.
  <https://doi.org/10.1145/882262.882345>
- **Fur pigmentation and dual-layer coat shading**: Chiang, Bitterli, Tappan and
  Burley, "A Practical and Controllable Hair and Fur Model for Production Path
  Tracing", Computer Graphics Forum, 2016. <https://doi.org/10.1111/cgf.12830>
- **Guard hair / underfur scattering separation**: Yan, Jensen, Rask and
  Jensen, "Physically-accurate fur reflectance: modeling, measurement and
  rendering", ACM TOG, 2015. <https://doi.org/10.1145/2816795.2818080>
- **Volume transport and phase function**: Matt Pharr, Wenzel Jakob and Greg
  Humphreys, *Physically Based Rendering* (4th ed.), "The Equation of Transfer"
  and "Phase Functions"; L. G. Henyey and J. L. Greenstein, 1941.
  <https://pbr-book.org/4ed/Volume_Scattering/Phase_Functions>
- **Ellipsoid shaping**: Inigo Quilez's ellipsoid distance bound is cited by the
  upstream fur studies in `THIRD_PARTY_NOTICES.md`.
  <https://iquilezles.org/articles/ellipsoids/>
- The upstream files also mention Krzysztof Narkowicz's ACES filmic curve; that
  curve is not used by `coat.blood`.

## Upstream MIT License

```text
MIT License

Copyright (c) 2026 Gökay Aydoğan

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## David Hoskins "Hash without Sine" MIT notice

```text
Copyright (c)2014 David Hoskins.

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```
