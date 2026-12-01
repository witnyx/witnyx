package com.witnyx.core.checks.quality;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * The SPDX License List bundled with Witnyx, and validation of SPDX licence expressions (SPDX 2.3 Annex D;
 * predicate isSpdxLic in docs/spikes/2026-11-14-r1-bsi-tr-03183-2.md). Licence and exception IDs are compared
 * case-insensitively; the operators AND, OR and WITH must be all upper or all lower case. NONE and NOASSERTION are
 * not licences. Instances are immutable.
 */
public final class SpdxLicenses {

    /** Longer expressions are rejected without parsing. */
    static final int MAX_LENGTH = 4096;
    /** Deeper nesting is rejected, so a hostile SBOM cannot exhaust the stack. */
    static final int MAX_DEPTH = 64;

    private static final String LICENSES = "/com/witnyx/core/quality/spdx-license-ids.txt";
    private static final String EXCEPTIONS = "/com/witnyx/core/quality/spdx-exception-ids.txt";
    private static final Pattern HEADER = Pattern.compile("^# SPDX License List (\\S+) ");
    private static final Pattern ID_STRING = Pattern.compile("[A-Za-z0-9.\\-]+");
    private static final Pattern LICENSE_REF =
            Pattern.compile("(DocumentRef-[A-Za-z0-9.\\-]+:)?LicenseRef-[A-Za-z0-9.\\-]+");
    private static final Pattern ADDITION_REF =
            Pattern.compile("(DocumentRef-[A-Za-z0-9.\\-]+:)?AdditionRef-[A-Za-z0-9.\\-]+");

    /** The bundled list once read; null until the first call of {@link #bundled()} succeeds. */
    private static volatile SpdxLicenses bundledList;

    private final String listVersion;
    private final Set<String> licenseIds;
    private final Set<String> exceptionIds;

    private SpdxLicenses(String listVersion, Set<String> licenseIds, Set<String> exceptionIds) {
        this.listVersion = listVersion;
        this.licenseIds = licenseIds;
        this.exceptionIds = exceptionIds;
    }

    /**
     * The bundled list, read on first use. A missing or broken resource throws {@link IllegalStateException} on every
     * call, never an {@code Error} (Plan 4A ruling 11).
     */
    public static SpdxLicenses bundled() {
        SpdxLicenses list = bundledList;
        if (list == null) {
            synchronized (SpdxLicenses.class) {
                list = bundledList;
                if (list == null) {
                    list = load(LICENSES, EXCEPTIONS);
                    bundledList = list;
                }
            }
        }
        return list;
    }

    /** The SPDX License List version the bundled IDs come from, e.g. "3.29.0". */
    public String listVersion() {
        return listVersion;
    }

    public boolean isLicenseId(String id) {
        return id != null && licenseIds.contains(id.toLowerCase(Locale.ROOT));
    }

    public boolean isExceptionId(String id) {
        return id != null && exceptionIds.contains(id.toLowerCase(Locale.ROOT));
    }

    /** Whether {@code expression} is a valid SPDX licence expression made of known IDs or LicenseRefs. */
    public boolean isValidExpression(String expression) {
        if (expression == null || expression.length() > MAX_LENGTH) {
            return false;
        }
        List<String> tokens = tokenize(expression);
        return !tokens.isEmpty() && new Parser(tokens).expression();
    }

    /** Splits on SPDX whitespace (space, tab, line breaks); parentheses are tokens of their own. */
    private static List<String> tokenize(String expression) {
        List<String> tokens = new ArrayList<>();
        StringBuilder word = new StringBuilder();
        for (int i = 0; i < expression.length(); i++) {
            char c = expression.charAt(i);
            boolean separator = c == ' ' || c == '\t' || c == '\n' || c == '\r';
            if (separator || c == '(' || c == ')') {
                if (!word.isEmpty()) {
                    tokens.add(word.toString());
                    word.setLength(0);
                }
                if (!separator) {
                    tokens.add(String.valueOf(c));
                }
            } else {
                word.append(c);
            }
        }
        if (!word.isEmpty()) {
            tokens.add(word.toString());
        }
        return tokens;
    }

    private static boolean isOperator(String token) {
        return switch (token) {
            case "AND", "and", "OR", "or", "WITH", "with" -> true;
            default -> false;
        };
    }

    /** Recursive descent over SPDX 2.3 Annex D: WITH binds tighter than AND, AND tighter than OR. */
    private final class Parser {

        private final List<String> tokens;
        private int position;
        private int depth;

        Parser(List<String> tokens) {
            this.tokens = tokens;
        }

        boolean expression() {
            return or() && position == tokens.size();
        }

        private boolean or() {
            if (!and()) {
                return false;
            }
            while (operator("OR")) {
                if (!and()) {
                    return false;
                }
            }
            return true;
        }

        private boolean and() {
            if (!term()) {
                return false;
            }
            while (operator("AND")) {
                if (!term()) {
                    return false;
                }
            }
            return true;
        }

        private boolean term() {
            if (accept("(")) {
                if (++depth > MAX_DEPTH) {
                    return false;
                }
                boolean inner = or() && accept(")");
                depth--;
                return inner;
            }
            if (!simple()) {
                return false;
            }
            return !operator("WITH") || exception();
        }

        /** A licence ID (optionally with "+") or a LicenseRef. */
        private boolean simple() {
            String token = next();
            if (token == null || isOperator(token) || token.equals("(") || token.equals(")")) {
                return false;
            }
            if (LICENSE_REF.matcher(token).matches() || isLicenseId(token)) {
                return true;
            }
            if (!token.endsWith("+")) {
                return false;
            }
            String base = token.substring(0, token.length() - 1);
            return ID_STRING.matcher(base).matches() && !base.endsWith("+") && isLicenseId(base);
        }

        private boolean exception() {
            String token = next();
            return token != null && (isExceptionId(token) || ADDITION_REF.matcher(token).matches());
        }

        /** Consumes the operator when the next token is it, in upper or lower case. */
        private boolean operator(String upperCase) {
            if (position < tokens.size()) {
                String token = tokens.get(position);
                if (token.equals(upperCase) || token.equals(upperCase.toLowerCase(Locale.ROOT))) {
                    position++;
                    return true;
                }
            }
            return false;
        }

        private boolean accept(String literal) {
            if (position < tokens.size() && tokens.get(position).equals(literal)) {
                position++;
                return true;
            }
            return false;
        }

        private String next() {
            return position < tokens.size() ? tokens.get(position++) : null;
        }
    }

    /** Reads the two ID lists from the class path. A missing, unreadable or broken one is an IllegalStateException. */
    static SpdxLicenses load(String licenseResource, String exceptionResource) {
        IdList licenses = read(licenseResource);
        IdList exceptions = read(exceptionResource);
        if (!licenses.version().equals(exceptions.version())) {
            throw new IllegalStateException("The bundled SPDX licence list is version " + licenses.version()
                    + " but the exception list is version " + exceptions.version());
        }
        return new SpdxLicenses(licenses.version(), licenses.ids(), exceptions.ids());
    }

    private record IdList(String version, Set<String> ids) {
    }

    private static IdList read(String resource) {
        try (InputStream in = SpdxLicenses.class.getResourceAsStream(resource)) {
            if (in == null) {
                throw new IllegalStateException("Missing bundled resource " + resource);
            }
            BufferedReader reader = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8));
            String header = reader.readLine();
            Matcher m = HEADER.matcher(header == null ? "" : header);
            if (!m.find()) {
                throw new IllegalStateException(resource + " does not start with an SPDX License List header");
            }
            Set<String> ids = new HashSet<>();
            for (String line = reader.readLine(); line != null; line = reader.readLine()) {
                String id = line.trim();
                if (!id.isEmpty() && !id.startsWith("#")) {
                    ids.add(id.toLowerCase(Locale.ROOT));
                }
            }
            return new IdList(m.group(1), Set.copyOf(ids));
        } catch (IOException e) {
            throw new IllegalStateException("Could not read bundled resource " + resource, e);
        }
    }
}
