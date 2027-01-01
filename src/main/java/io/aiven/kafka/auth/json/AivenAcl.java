/*
 * Copyright 2019 Aiven Oy https://aiven.io
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package io.aiven.kafka.auth.json;

import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.EnumSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

import org.apache.kafka.common.acl.AclOperation;
import org.apache.kafka.common.resource.ResourceType;

import io.aiven.kafka.auth.nameformatters.LegacyOperationNameFormatter;
import io.aiven.kafka.auth.nativeacls.ResourcePatternParser;
import io.aiven.kafka.auth.utils.ResourceLiteralWildcardMatcher;

import com.google.gson.annotations.SerializedName;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

public class AivenAcl {

    private static final Logger LOGGER = LoggerFactory.getLogger(AivenAcl.class);

    private static final String WILDCARD_HOST = "*";

    private transient volatile CidrRange cidr;

    @SerializedName("principal_type")
    public final String principalType;

    @SerializedName("principal")
    public final Pattern principalRe;

    @SerializedName("operation")
    public final Pattern operationRe;

    public final List<AclOperationType> operations;

    @SerializedName("resource")
    public final Pattern resourceRe;

    @SerializedName("resource_pattern")
    public final String resourceRePattern;

    @SerializedName("resource_literal")
    public final String resourceLiteral;

    @SerializedName("resource_prefix")
    public final String resourcePrefix;

    private transient List<ResourceType> resourceTypes;

    @SerializedName("permission_type")
    private final AclPermissionType permissionType;

    @SerializedName("host")
    private final String hostMatcher;

    private final boolean hidden;

    public AivenAcl(
        final String principalType,
        final String principal,
        final String host,
        final String operation,
        final String resource,
        final String resourcePattern,
        final String resourceLiteral,
        final String resourcePrefix,
        final AclPermissionType permissionType,
        final boolean hidden
    ) {
        this.principalType = principalType;
        this.principalRe = Pattern.compile(principal);
        this.hostMatcher = host;
        this.operationRe = Pattern.compile(operation);
        this.operations = null;
        this.resourceRe = Objects.nonNull(resource) ? Pattern.compile(resource) : null;
        this.resourceRePattern = resourcePattern;
        this.resourceLiteral = resourceLiteral;
        this.resourcePrefix = resourcePrefix;
        this.permissionType = Objects.requireNonNullElse(permissionType, AclPermissionType.ALLOW);
        this.hidden = hidden;
    }

    public AivenAcl(
        final String principalType,
        final String principal,
        final String host,
        final List<AclOperationType> operations,
        final String resource,
        final String resourcePattern,
        final String resourceLiteral,
        final String resourcePrefix,
        final AclPermissionType permissionType,
        final boolean hidden
    ) {
        this.principalType = principalType;
        this.principalRe = Pattern.compile(principal);
        this.hostMatcher = host;
        this.operationRe = null;
        this.operations = operations;
        this.resourceRe = Objects.nonNull(resource) ? Pattern.compile(resource) : null;
        this.resourceRePattern = resourcePattern;
        this.resourceLiteral = resourceLiteral;
        this.resourcePrefix = resourcePrefix;
        this.permissionType = Objects.requireNonNullElse(permissionType, AclPermissionType.ALLOW);
        this.hidden = hidden;
    }

    public AclPermissionType getPermissionType() {
        // Gson does not call the constructor, and the default deserializer will set `this.permissionType` to null
        // if `permission_type` is not included in the json to be deserialized.
        // Therefore, this method should be the only way to correctly retrieve the permission type.
        // In order to fix this, a custom deserializer for `AivenAcl` should be implemented.
        return permissionType == null ? AclPermissionType.ALLOW : permissionType;
    }

    public String getHostMatcher() {
        // Same thing as getPermissionType(), host matching has been added later, and to be backward compatible
        // we consider a missing "host" field in the ACL json the same as WILDCARD_HOST ("*")
        return hostMatcher == null ? WILDCARD_HOST : hostMatcher;
    }

    /**
     * Check if request matches this rule.
     */
    public Boolean match(final String principalType,
                            final String principal,
                            final String host,
                            final AclOperation operation,
                            final String resource) {
        // Cheap checks first: the principal regex allocates a Matcher.
        if ((this.principalType == null || this.principalType.equals(principalType))
                && this.hostMatch(host) && this.matchOperation(operation)) {
            final Matcher mp = this.principalRe.matcher(principal);
            return mp.matches() && this.resourceMatch(resource, mp);
        }
        return false;
    }

    public boolean matchPrincipal(final String principalType, final String principal) {
        if (this.principalType == null || this.principalType.equals(principalType)) {
            final Matcher mp = this.principalRe.matcher(principal);
            return mp.matches();
        }
        return false;
    }

    /* Some operations implicitly allow describe operation, but with allow rules only */
    private static final Set<AclOperation> IMPLIES_DESCRIBE = Collections.unmodifiableSet(
        EnumSet.of(AclOperation.DESCRIBE, AclOperation.READ, AclOperation.WRITE,
            AclOperation.DELETE, AclOperation.ALTER));

    private static final Set<AclOperation> IMPLIES_DESCRIBE_CONFIGS = Collections.unmodifiableSet(
        EnumSet.of(AclOperation.DESCRIBE_CONFIGS, AclOperation.ALTER_CONFIGS));


    public boolean matchOperation(final AclOperation operation) {
        if (this.operations != null) {
            for (final var mo : this.operations) {
                if (matchSingleOperation(operation, mo)) {
                    return true;
                }
            }
            return false;
        } else {
            final Matcher mo = this.operationRe.matcher(LegacyOperationNameFormatter.format(operation));
            return mo.matches();
        }
    }

    private boolean matchSingleOperation(final AclOperation operation, final AclOperationType mo) {
        if (mo.nativeType == AclOperation.ALL) {
            return true;
        } else if (getPermissionType() == AclPermissionType.ALLOW) {
            switch (operation) {
                case DESCRIBE:
                    if (IMPLIES_DESCRIBE.contains(mo.nativeType)) {
                        return true;
                    }
                    break;
                case DESCRIBE_CONFIGS:
                    if (IMPLIES_DESCRIBE_CONFIGS.contains(mo.nativeType)) {
                        return true;
                    }
                    break;
                default:
                    if (operation == mo.nativeType) {
                        return true;
                    }
            }
        } else {
            if (operation == mo.nativeType) {
                return true;
            }
        }
        return false;
    }

    public boolean hostMatch(final String host) {
        if (hostMatcher == null || hostMatcher.equals(WILDCARD_HOST) || hostMatcher.equals(host)) {
            return true;
        }
        if (hostMatcher.indexOf('/') < 0) {
            return false;
        }
        final CidrRange range = cidrRange();
        return range != null && range.contains(host);
    }

    private CidrRange cidrRange() {
        CidrRange range = cidr;
        if (range == null) {
            range = CidrRange.parse(hostMatcher);
            if (range == null) {
                LOGGER.warn("Invalid CIDR host pattern '{}' in ACL, it will never match", hostMatcher);
            }
            cidr = range == null ? CidrRange.INVALID : range;
        }
        return range == CidrRange.INVALID ? null : range;
    }

    /** CIDR host pattern (KIP-1276), e.g. 10.0.0.0/8 or 2001:db8::/32. */
    static final class CidrRange {
        private static final Pattern IPV4_LITERAL =
            Pattern.compile("(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})");
        private static final Pattern IPV6_LITERAL = Pattern.compile("[0-9a-fA-F:.]*:[0-9a-fA-F:.]*");

        static final CidrRange INVALID = new CidrRange(new byte[0], 0);

        private final byte[] network;
        private final int prefixLength;

        private CidrRange(final byte[] network, final int prefixLength) {
            this.network = network;
            this.prefixLength = prefixLength;
        }

        static CidrRange parse(final String pattern) {
            final int slash = pattern.indexOf('/');
            if (slash <= 0 || slash != pattern.lastIndexOf('/')) {
                return null;
            }
            final byte[] address = toBytes(pattern.substring(0, slash));
            if (address == null) {
                return null;
            }
            final String prefix = pattern.substring(slash + 1);
            if (prefix.isEmpty() || prefix.length() > 3 || !prefix.chars().allMatch(c -> c >= '0' && c <= '9')) {
                return null;
            }
            final int prefixLength = Integer.parseInt(prefix);
            if (prefixLength > address.length * 8) {
                return null;
            }
            return new CidrRange(address, prefixLength);
        }

        boolean contains(final String host) {
            final byte[] address = toBytes(host);
            if (address == null || address.length != network.length) {
                return false;
            }
            final int fullBytes = prefixLength / 8;
            for (int i = 0; i < fullBytes; i++) {
                if (address[i] != network[i]) {
                    return false;
                }
            }
            final int remainingBits = prefixLength % 8;
            if (remainingBits == 0) {
                return true;
            }
            final int mask = (0xFF << (8 - remainingBits)) & 0xFF;
            return (address[fullBytes] & mask) == (network[fullBytes] & mask);
        }

        // Only strict IP literals are accepted so that no DNS lookup can happen.
        private static byte[] toBytes(final String ip) {
            if (ip == null) {
                return null;
            }
            if (ip.indexOf(':') < 0) {
                return ipv4Bytes(ip);
            }
            if (!IPV6_LITERAL.matcher(ip).matches()) {
                return null;
            }
            try {
                final InetAddress address = InetAddress.getByName(ip);
                return address instanceof Inet6Address ? address.getAddress() : null;
            } catch (final UnknownHostException e) {
                return null;
            }
        }

        private static byte[] ipv4Bytes(final String ip) {
            final Matcher m = IPV4_LITERAL.matcher(ip);
            if (!m.matches()) {
                return null;
            }
            final byte[] bytes = new byte[4];
            for (int i = 0; i < 4; i++) {
                final int octet = Integer.parseInt(m.group(i + 1));
                if (octet > 255) {
                    return null;
                }
                bytes[i] = (byte) octet;
            }
            return bytes;
        }
    }

    /** Whether the host matcher is a syntactically valid CIDR pattern. */
    public static boolean isValidCidr(final String pattern) {
        return CidrRange.parse(pattern) != null;
    }

    /** Throws if the host matcher looks like a CIDR pattern (contains '/') but is not valid. */
    public void validateHost() {
        if (hostMatcher != null && hostMatcher.indexOf('/') >= 0 && !isValidCidr(hostMatcher)) {
            throw new IllegalArgumentException("Invalid CIDR host pattern: '" + hostMatcher + "'");
        }
    }

    private boolean resourceMatch(final String resource, final Matcher principalBackreference) {
        if (this.resourceRe != null) {
            return this.resourceRe.matcher(resource).matches();
        } else if (this.resourceRePattern != null && principalBackreference != null) {
            try {
                final String resourceReStr = expandResourcePattern(this.resourceRePattern, principalBackreference);
                final Pattern resourceRe = Pattern.compile(resourceReStr);
                return resourceRe.matcher(resource).matches();
            } catch (final PatternSyntaxException e) {
                LOGGER.warn("Invalid resource pattern '{}' after substituting client principal: {}",
                    this.resourceRePattern, e.getDescription());
                return false;
            }
        } else if (this.resourceLiteral != null) {
            return ResourceLiteralWildcardMatcher.match(this.resourceLiteral, resource)
                || this.resourceLiteral.equals(resource);
        } else if (this.resourcePrefix != null) {
            return resource != null && resource.startsWith(this.resourcePrefix);
        }
        return false;
    }

    private static String expandResourcePattern(final String template, final Matcher matcher) {
        final StringBuilder resourcePattern = new StringBuilder(template.length());
        final int length = template.length();
        int i = 0;
        while (i < length) {
            final char c = template.charAt(i);
            if (c == '\\' && i + 1 < length) {
                resourcePattern.append(template.charAt(i + 1));
                i += 2;
            } else if (c == '$') {
                final Substitution substitution = substitutionAt(template, i, matcher);
                if (substitution == null) {
                    resourcePattern.append(c);
                    i++;
                } else {
                    resourcePattern.append(Pattern.quote(substitution.value()));
                    i = substitution.end() + 1;
                }
            } else {
                resourcePattern.append(c);
                i++;
            }
        }
        return resourcePattern.toString();
    }

    private static Substitution substitutionAt(final String template, final int start, final Matcher matcher) {
        final int next = start + 1;
        final int length = template.length();
        if (next >= length) {
            return null;
        }
        if (template.charAt(next) == '{') {
            final int close = template.indexOf('}', next + 1);
            if (close < 0) {
                return null;
            }
            return matchSubstitution(template.substring(next + 1, close), close, matcher);
        }
        int j = next;
        while (j < length && Character.isDigit(template.charAt(j))) {
            j++;
        }
        if (j == next) {
            return null;
        }
        return matchSubstitution(template.substring(next, j), j - 1, matcher);
    }

    private static Substitution matchSubstitution(final String name, final int end, final Matcher matcher) {
        final String value = resolveGroup(matcher, name);
        return value == null ? null : new Substitution(value, end);
    }

    private record Substitution(String value, int end) {
    }

    private static String resolveGroup(final Matcher matcher, final String name) {
        try {
            if (name.chars().allMatch(Character::isDigit)) {
                final int group = Integer.parseInt(name);
                if (group > matcher.groupCount()) {
                    return null;
                }
                final String value = matcher.group(group);
                return value == null ? "" : value;
            }
            final String value = matcher.group(name);
            return value == null ? "" : value;
        } catch (final IllegalArgumentException | IndexOutOfBoundsException e) {
            return null;
        }
    }

    public boolean matchResourceType(final ResourceType resourceType) {
        if (this.resourceTypes == null) {
            final List<ResourceType> result = new ArrayList<>();
            if (resourceRe != null) {
                result.addAll(ResourcePatternParser.parseResourceTypes(resourceRe.pattern()));
            } else if (resourceLiteral != null) {
                ResourcePatternParser.parseLiteral(resourceLiteral).ifPresent(
                        resourcePattern -> result.add(resourcePattern.resourceType()));
            } else if (resourcePrefix != null) {
                ResourcePatternParser.parsePrefixed(resourcePrefix).ifPresent(
                        resourcePattern -> result.add(resourcePattern.resourceType()));
            }
            this.resourceTypes = result;
        }
        return this.resourceTypes.contains(resourceType);
    }

    @Override
    public boolean equals(final Object o) {
        if (this == o) {
            return true;
        }
        if (o == null || getClass() != o.getClass()) {
            return false;
        }
        final AivenAcl aivenAcl = (AivenAcl) o;
        return equalsPrincipal(aivenAcl)
            && getHostMatcher().equals(aivenAcl.getHostMatcher())
            && comparePattern(operationRe, aivenAcl.operationRe)
            && equalsResource(aivenAcl)
            && getPermissionType() == aivenAcl.getPermissionType() // always compare permission type using getter
            && hidden == aivenAcl.hidden;
    }

    private boolean equalsPrincipal(final AivenAcl aivenAcl) {
        return Objects.equals(principalType, aivenAcl.principalType)
            && comparePattern(principalRe, aivenAcl.principalRe);
    }

    private boolean equalsResource(final AivenAcl aivenAcl) {
        return comparePattern(resourceRe, aivenAcl.resourceRe)
            && Objects.equals(resourceRePattern, aivenAcl.resourceRePattern)
            && Objects.equals(resourceLiteral, aivenAcl.resourceLiteral)
            && Objects.equals(resourcePrefix, aivenAcl.resourcePrefix);
    }

    private boolean comparePattern(final Pattern p1, final Pattern p2) {
        // this method should be used only for testing purposes, as it does not represent a complete
        // comparison of two Patterns.
        if (p1 == null && p2 == null) {
            return true;
        }
        if (p1 == null || p2 == null) {
            return false;
        }

        return p1.toString().equals(p2.toString());
    }

    @Override
    public int hashCode() {
        return Objects.hash(
            principalType, principalRe, hostMatcher, operationRe, operations, resourceRe,
            resourceRePattern, resourceLiteral, resourcePrefix, getPermissionType()
        );
    }

    @Override
    public String toString() {
        return "AivenAcl{"
                + "principalType='" + principalType
                + "', principalRe=" + principalRe
                + ", operationRe=" + operationRe
                + ", resource='" + getResourceString()
                + "', permissionType=" + getPermissionType()
                + ", hostMatcher='" + getHostMatcher()
                + ", hidden=" + hidden
                + "'}";
    }

    private String getResourceString() {
        if (resourceRe != null) {
            return resourceRe.toString();
        } else if (resourceRePattern != null) {
            return resourceRePattern;
        } else if (resourceLiteral != null) {
            return resourceLiteral + " (LITERAL)";
        } else {
            return resourcePrefix + " (PREFIXED)";
        }
    }

    public boolean isHidden() {
        return hidden;
    }
}
