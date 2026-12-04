package com.witnyx.core.diff;

import com.witnyx.core.sbom.Component;
import com.witnyx.core.sbom.Purl;
import com.witnyx.core.sbom.Sbom;
import com.witnyx.core.sbom.VersionComparator;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.TreeMap;
import java.util.TreeSet;

/**
 * The components of two SBOMs compared (Plan X1). A component is matched by its package URL without version and
 * qualifiers, or by its name when it has no package URL. The versions of one package are compared as a set, because
 * an SBOM can hold several; licences too, and for every package on both sides, even when its versions stayed. Every
 * list is sorted by package URL, then by name for the components without one.
 */
public record SbomDiff(List<Entry> added, List<Entry> removed, List<Update> updated,
                       List<LicenceChange> licenceChanges) {

    /** A package added or removed: its versions and licences in that SBOM. {@code purl} is null when it has none. */
    public record Entry(String purl, String name, List<String> versions, List<String> licences) {
        public Entry {
            versions = List.copyOf(versions);
            licences = List.copyOf(licences);
        }
    }

    /** A package whose set of versions changed. */
    public record Update(String purl, String name, List<String> oldVersions, List<String> newVersions) {
        public Update {
            oldVersions = List.copyOf(oldVersions);
            newVersions = List.copyOf(newVersions);
        }
    }

    /** A package on both sides whose set of licences changed. */
    public record LicenceChange(String purl, String name, List<String> oldLicences, List<String> newLicences) {
        public LicenceChange {
            oldLicences = List.copyOf(oldLicences);
            newLicences = List.copyOf(newLicences);
        }
    }

    public SbomDiff {
        added = List.copyOf(added);
        removed = List.copyOf(removed);
        updated = List.copyOf(updated);
        licenceChanges = List.copyOf(licenceChanges);
    }

    public static SbomDiff of(Sbom older, Sbom newer) {
        Map<String, Package> old = packages(older);
        Map<String, Package> now = packages(newer);
        List<Entry> added = new ArrayList<>();
        List<Entry> removed = new ArrayList<>();
        List<Update> updated = new ArrayList<>();
        List<LicenceChange> licences = new ArrayList<>();
        for (Package p : old.values()) {
            Package n = now.get(p.key());
            if (n == null) {
                removed.add(p.entry());
                continue;
            }
            if (!p.versions().equals(n.versions())) {
                updated.add(new Update(p.purl(), p.name(), List.copyOf(p.versions()), List.copyOf(n.versions())));
            }
            if (!p.licences().equals(n.licences())) {
                licences.add(new LicenceChange(p.purl(), p.name(), List.copyOf(p.licences()),
                        List.copyOf(n.licences())));
            }
        }
        now.values().stream().filter(n -> !old.containsKey(n.key())).forEach(n -> added.add(n.entry()));
        return new SbomDiff(added, removed, updated, licences);
    }

    /** Whether the two SBOMs hold the same packages, versions and licences. */
    public boolean isEmpty() {
        return added.isEmpty() && removed.isEmpty() && updated.isEmpty() && licenceChanges.isEmpty();
    }

    /** The packages of an SBOM by key, in key order: package URLs first, then names. */
    private static Map<String, Package> packages(Sbom sbom) {
        Map<String, Package> packages = new TreeMap<>();
        for (Component c : sbom.components()) {
            Purl purl = c.purl();
            String key;
            Package p;
            if (purl != null) {
                key = "1" + purl.withoutVersion().canonical();
                p = packages.computeIfAbsent(key, k -> new Package(k, purl.withoutVersion().canonical(),
                        purl.displayName(), versionOrder(VersionComparator.forPurlType(purl.type()))));
            } else {
                String name = c.name() == null ? "" : c.name();
                key = "2" + name;
                p = packages.computeIfAbsent(key, k -> new Package(k, null, name,
                        versionOrder(VersionComparator.INSTANCE)));
            }
            String version = c.version() != null ? c.version() : purl == null ? null : purl.version();
            if (version != null) {
                p.versions().add(version);
            }
            c.licenses().stream().map(String::strip).filter(l -> !l.isEmpty()).forEach(p.licences()::add);
        }
        return packages;
    }

    /** A version order that never calls two different strings equal, so a TreeSet keeps both. */
    private static Comparator<String> versionOrder(Comparator<String> versions) {
        return versions.thenComparing(Comparator.naturalOrder());
    }

    private record Package(String key, String purl, String name, TreeSet<String> versions, TreeSet<String> licences) {

        Package(String key, String purl, String name, Comparator<String> versionOrder) {
            this(key, purl, Objects.requireNonNull(name), new TreeSet<>(versionOrder), new TreeSet<>());
        }

        Entry entry() {
            return new Entry(purl, name, List.copyOf(versions), List.copyOf(licences));
        }
    }
}
