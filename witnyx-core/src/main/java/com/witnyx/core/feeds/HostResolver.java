package com.witnyx.core.feeds;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.List;

/**
 * Looks up every address of a host name, for the address check of a security.txt URL from the config file (Plan 4A
 * ruling 8). It is injected so that tests can give any answer without DNS.
 */
@FunctionalInterface
public interface HostResolver {

    /** The system's resolver, the one HttpClient uses too. */
    HostResolver SYSTEM = host -> List.of(InetAddress.getAllByName(host));

    /**
     * Every address of {@code host}, as {@link java.net.URI#getHost()} gives it (an IPv6 literal keeps its
     * brackets). An empty list counts as a failed lookup.
     */
    List<InetAddress> resolve(String host) throws UnknownHostException;
}
