<?php
// SanMiguelBoundary.php

class SanMiguelBoundary {
    /**
     * Centroid coordinate of Barangay San Miguel, Manolo Fortich, Bukidnon.
     */
    private const CENTER_LAT = 8.387544;
    private const CENTER_LNG = 124.836085;

    /**
     * Polygon vertices [latitude, longitude] defining the Barangay San Miguel perimeter
     * from Google Maps coordinates.
     */
    private const POLYGON_VERTICES = [
        [8.357442524700764, 124.84203422430286],
        [8.394318897655378, 124.81442733509243],
        [8.410870745112009, 124.85179423563987]
    ];

    /**
     * Returns the polygon vertices as an array of [lat, lng] pairs.
     */
    public static function getPolygonVertices(): array {
        return self::POLYGON_VERTICES;
    }

    /**
     * Returns the center coordinate [lat, lng].
     */
    public static function getCenter(): array {
        return [self::CENTER_LAT, self::CENTER_LNG];
    }

    /**
     * Returns JSON-encoded polygon vertices for direct injection into Leaflet JS.
     */
    public static function getPolygonJson(): string {
        return json_encode(self::POLYGON_VERTICES, JSON_THROW_ON_ERROR);
    }

    /**
     * Computes the tight bounding box of the boundary polygon.
     */
    public static function getBoundingBox(): array {
        $lats = array_column(self::POLYGON_VERTICES, 0);
        $lngs = array_column(self::POLYGON_VERTICES, 1);

        return [
            'minLat' => min($lats),
            'maxLat' => max($lats),
            'minLng' => min($lngs),
            'maxLng' => max($lngs)
        ];
    }

    /**
     * Returns padded map panning bounds [[south, west], [north, east]] as JSON for Leaflet maxBounds.
     */
    public static function getPaddedMapBoundsJson(float $paddingDeg = 0.025): string {
        $box = self::getBoundingBox();
        $bounds = [
            [$box['minLat'] - $paddingDeg, $box['minLng'] - $paddingDeg],
            [$box['maxLat'] + $paddingDeg, $box['maxLng'] + $paddingDeg]
        ];
        return json_encode($bounds, JSON_THROW_ON_ERROR);
    }

    /**
     * Validates whether a given [lat, lng] coordinate lies inside or on the boundary
     * of Barangay San Miguel using Bounding-Box pre-filtering + Ray-Casting Point-in-Polygon.
     */
    public static function isInside(float $lat, float $lng): bool {
        if (!is_finite($lat) || !is_finite($lng)) {
            return false;
        }

        $box = self::getBoundingBox();
        if (
            $lat < $box['minLat'] || $lat > $box['maxLat'] ||
            $lng < $box['minLng'] || $lng > $box['maxLng']
        ) {
            return false;
        }

        $vertices = self::POLYGON_VERTICES;
        $count    = count($vertices);
        if ($count < 3) {
            return false;
        }

        $inside = false;
        for ($i = 0, $j = $count - 1; $i < $count; $j = $i++) {
            $latI = (float)$vertices[$i][0];
            $lngI = (float)$vertices[$i][1];
            $latJ = (float)$vertices[$j][0];
            $lngJ = (float)$vertices[$j][1];

            if (self::isPointOnSegment($lat, $lng, $latI, $lngI, $latJ, $lngJ)) {
                return true;
            }

            $intersects = (($latI > $lat) !== ($latJ > $lat))
                && ($lng < ($lngJ - $lngI) * ($lat - $latI) / ($latJ - $latI) + $lngI);

            if ($intersects) {
                $inside = !$inside;
            }
        }

        return $inside;
    }

    /**
     * Checks if a point lies directly on a polygon boundary edge within floating-point tolerance.
     */
    private static function isPointOnSegment(
        float $pLat,
        float $pLng,
        float $aLat,
        float $aLng,
        float $bLat,
        float $bLng,
        float $epsilon = 1e-9
    ): bool {
        $cross = ($pLat - $aLat) * ($bLng - $aLng) - ($pLng - $aLng) * ($bLat - $aLat);
        if (abs($cross) > $epsilon) {
            return false;
        }

        $minLat = min($aLat, $bLat) - $epsilon;
        $maxLat = max($aLat, $bLat) + $epsilon;
        $minLng = min($aLng, $bLng) - $epsilon;
        $maxLng = max($aLng, $bLng) + $epsilon;

        return ($pLat >= $minLat && $pLat <= $maxLat && $pLng >= $minLng && $pLng <= $maxLng);
    }

    /**
     * Standard human-readable rejection message for out-of-bounds submissions.
     */
    public static function getOutOfBoundsMessage(): string {
        return 'Location coordinates must be strictly within the Barangay San Miguel boundary.';
    }
}