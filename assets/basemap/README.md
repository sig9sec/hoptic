# Basemap

`world.pmtiles` is a coarse world vector basemap (country fills, boundaries,
graticule lines, country centroids) vendored from the
[maplibre/demotiles](https://github.com/maplibre/demotiles) project
(`pmtiles/vector/world.pmtiles` on the `gh-pages` branch).

- Tiles: (c) MapLibre contributors, BSD-3-Clause
  (https://github.com/maplibre/demotiles/blob/gh-pages/LICENSE)
- Data: Natural Earth, public domain (https://naturalearthdata.com/)

It is served by hoptic at `/basemap/world.pmtiles` and read by the UI with
HTTP range requests. Router geolocation is city-level, so a coarse basemap
is all the map view needs. To update it, re-download the file from the URL
above.
