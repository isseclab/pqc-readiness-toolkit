-- Version 2: addresses that never responded are not assets.
-- Observations with status 'error' (no response / unreachable) are no longer stored; remove existing ones,
-- drop assets that only ever had them, and point every asset at its latest real observation.
DELETE FROM observations WHERE status = 'error';
DELETE FROM assets WHERE id NOT IN (SELECT DISTINCT asset_id FROM observations);
UPDATE assets SET
  current_observation_id = (SELECT o.id FROM observations o WHERE o.asset_id = assets.id
                            ORDER BY o.observed_at DESC, o.id DESC LIMIT 1),
  current_status = (SELECT o.status FROM observations o WHERE o.asset_id = assets.id
                    ORDER BY o.observed_at DESC, o.id DESC LIMIT 1),
  last_seen = (SELECT MAX(o.observed_at) FROM observations o WHERE o.asset_id = assets.id),
  first_seen = (SELECT MIN(o.observed_at) FROM observations o WHERE o.asset_id = assets.id);
