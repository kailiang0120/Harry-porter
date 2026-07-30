use crate::ListenerEndpoint;
use std::collections::BTreeMap;

/// Groups native socket rows by the complete listener endpoint identity.
///
/// Different operating-system APIs can report the same endpoint more than
/// once, sometimes with different subsets of associated process IDs. This is
/// the single normalization path used after every socket adapter, so a row is
/// never merged merely because its port matches another row's port.
#[must_use]
pub fn normalize_listener_endpoints(
    endpoints: impl IntoIterator<Item = ListenerEndpoint>,
) -> Vec<ListenerEndpoint> {
    let mut grouped = BTreeMap::<String, ListenerEndpoint>::new();

    for endpoint in endpoints {
        let endpoint = endpoint.normalized();
        let key = endpoint.endpoint_key();
        if let Some(existing) = grouped.get_mut(&key) {
            existing.owning_pids.extend(endpoint.owning_pids);
            existing.owning_pids.sort_unstable();
            existing.owning_pids.dedup();
        } else {
            grouped.insert(key, endpoint);
        }
    }

    grouped.into_values().collect()
}

#[cfg(test)]
mod tests {
    use super::normalize_listener_endpoints;
    use crate::ListenerEndpoint;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    #[test]
    fn unions_duplicate_rows_without_merging_address_families() {
        let endpoints = normalize_listener_endpoints([
            ListenerEndpoint::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 43123, vec![9, 7]),
            ListenerEndpoint::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 43123, vec![8, 7]),
            ListenerEndpoint::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 43123, vec![9]),
        ]);

        assert_eq!(endpoints.len(), 2);
        assert_eq!(endpoints[0].owning_pids, vec![7, 8, 9]);
        assert_eq!(endpoints[1].owning_pids, vec![9]);
        assert_ne!(endpoints[0].address_family, endpoints[1].address_family);
    }

    #[test]
    fn canonicalizes_fake_rows_before_grouping() {
        let mut endpoint =
            ListenerEndpoint::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 43123, vec![3, 3, 2]);
        endpoint.network_exposed = true;

        let normalized = normalize_listener_endpoints([endpoint]);

        assert_eq!(normalized[0].owning_pids, vec![2, 3]);
        assert!(!normalized[0].network_exposed);
    }
}
