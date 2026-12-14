"""The ``radius_profiles`` origin of the vpn family; this module holds no tools or handlers.

The RADIUS profile update and delete tools (update_radius_profile, delete_radius_profile) are
registered by ``registrar.register_4``, which the loader map (``catalog/loaders.py``) still
indexes under this origin; they call the site configuration CRUD core in
``shared_shapes._site_config_shared`` on the Classic REST route the controller UI uses. The
create tool's handler is ``vpn._create_radius_profile``. The published Integration API serves
RADIUS profiles GET-only (list_radius_profiles).
"""

from __future__ import annotations
