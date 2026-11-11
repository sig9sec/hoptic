// MapLibre style for hoptic's map view: a coarse dark world from the
// vendored PMTiles basemap (country fills, boundaries, graticule). Labels
// are deliberately absent from the basemap; hop labels come from deck.gl,
// which renders text without a glyph server, keeping every byte local.

export interface StyleSource {
  type: "vector";
  url: string;
  attribution: string;
}

export function hopticMapStyle(): unknown {
  return {
    version: 8,
    sources: {
      basemap: {
        type: "vector",
        url: "pmtiles:///basemap/world.pmtiles",
        attribution: "(c) MapLibre demotiles - Natural Earth",
      } satisfies StyleSource,
    },
    layers: [
      {
        id: "background",
        type: "background",
        paint: { "background-color": "#0b0b0f" },
      },
      {
        id: "countries-fill",
        type: "fill",
        source: "basemap",
        "source-layer": "countries",
        paint: { "fill-color": "#1b1b23", "fill-outline-color": "#2c2c36" },
      },
      {
        id: "countries-boundary",
        type: "line",
        source: "basemap",
        "source-layer": "countries",
        paint: { "line-color": "#3a3a46", "line-width": 0.6 },
      },
      {
        id: "geolines",
        type: "line",
        source: "basemap",
        "source-layer": "geolines",
        paint: { "line-color": "#232329", "line-width": 0.7 },
      },
    ],
  };
}
