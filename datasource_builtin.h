/*
    This file is part of Kismet

    Kismet is free software; you can redistribute it and/or modify
    it under the terms of the GNU General Public License as published by
    the Free Software Foundation; either version 2 of the License, or
    (at your option) any later version.

    Kismet is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU General Public License for more details.

    You should have received a copy of the GNU General Public License
    along with Kismet; if not, write to the Free Software
    Foundation, Inc., 59 Temple Place, Suite 330, Boston, MA  02111-1307  USA
*/

#ifndef __DATASOURCE_BUILTIN_H__
#define __DATASOURCE_BUILTIN_H__

#include "config.h"

#include <vector>

#include "datasource_catalog.h"
#include "kis_datasource.h"

// The datasource types built into the server, in the order they are registered.  Plugins
// register theirs later.  datasource_catalog.h copies this list for kismet_list_sources.
std::vector<shared_datasource_builder> builtin_datasource_builders();

// What each builder registers, for comparing with the catalog.  The helper binary is set by
// the datasource, so each builder builds a throwaway one, as listing interfaces does.
std::vector<datasource_catalog_observed> observe_datasource_builders(
        const std::vector<shared_datasource_builder>& builders);

#endif
