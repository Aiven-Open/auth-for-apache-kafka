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

import java.util.List;

import org.apache.kafka.common.acl.AclOperation;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

public class AivenAclTest {
    @Test
    public void testAivenAclEntry() {
        // Basic test: defined principal type plus principal, operation and resource regex
        AivenAcl entry = new AivenAcl(
            "User", // principal type
            "^CN=p_(.*)_s$", // principal
            "*", // host
            "^(Describe|Read)$", // operation
            "^Topic:p_(.*)_s", // resource,
            null, // resource pattern
            null, // resource literal
            null, // resource prefix
            null, // permission type
            false // hidden
        );

        assertTrue(entry.match("User",  "CN=p_pass_s", "*", AclOperation.READ, "Topic:p_pass_s"));
        assertFalse(entry.match("User", "CN=fail", "*", AclOperation.READ, "Topic:p_pass_s"));
        assertFalse(entry.match("User", "CN=p_pass_s", "*", AclOperation.WRITE, "Topic:p_pass_s"));
        assertFalse(entry.match("User", "CN=p_pass_s", "*", AclOperation.READ, "Topic:fail"));
        assertFalse(entry.match("NonUser", "CN=p_pass_s", "*", AclOperation.READ, "Topic:p_pass_s"));

        // Test with principal undefined
        entry = new AivenAcl(
            null, // principal type
            "^CN=p_(.*)_s$", // principal
            "*", // host
            "^(Describe|Read)$", // operation
            "^Topic:p_(.*)_s", // resource
            null, // resource pattern
            null, // resource literal
            null, // resource prefix
            null, // permission type
            false // hidden
        );

        assertTrue(entry.match("User", "CN=p_pass_s", "*", AclOperation.READ, "Topic:p_pass_s"));
        assertTrue(entry.match("NonUser", "CN=p_pass_s", "*", AclOperation.READ, "Topic:p_pass_s"));
        assertFalse(entry.match("User", "CN=fail", "*", AclOperation.READ, "Topic:p_pass_s"));
        assertFalse(entry.match("User", "CN=p_pass_s", "*", AclOperation.READ, "Topic:fail"));

        // Test resources defined by pattern
        entry = new AivenAcl(
            "User", // principal type
            "^CN=p_(?<username>[a-z0-9]+)_s$", // principal
            "*", // host
            "^(Describe|Read)$", // operation
            null, // resource
            "^Topic:p_${username}_s\\$", // resource pattern
            null, // resource literal
            null, // resource prefix
            null, // permission type
            false // hidden
        );

        assertTrue(entry.match("User", "CN=p_user1_s", "*", AclOperation.READ, "Topic:p_user1_s"));
        assertTrue(entry.match("User", "CN=p_user2_s", "*", AclOperation.READ, "Topic:p_user2_s"));
        assertFalse(entry.match("User", "CN=p_user1_s", "*", AclOperation.READ, "Topic:p_user2_s"));
        assertFalse(entry.match("User", "CN=p_user2_s", "*", AclOperation.READ, "Topic:p_user1_s"));

        // Test resources defined by literal match
        entry = new AivenAcl(
                "User", // principal type
                "^CN=p_(?<username>[a-z0-9]+)_s$", // principal
                "*", // host
                "^(Describe|Read)$", // operation
                null, // resource
                null, // resource pattern
                "Topic:^(][", // invalid regex just to show that the match is a literal string
                null, // resource prefix
                null, // permission type
                false // hidden
        );

        assertTrue(entry.match("User", "CN=p_user1_s", "*", AclOperation.READ, "Topic:^(]["));
        assertFalse(entry.match("User", "CN=p_user1_s", "*", AclOperation.READ, "Topic:wrong_topic"));


        // Test resources defined by prefix match
        entry = new AivenAcl(
                "User", // principal type
                "^CN=p_(?<username>[a-z0-9]+)_s$", // principal
                "*", // host
                "^(Describe|Read)$", // operation
                null, // resource
                null, // resource pattern
                null, // resource literal
                "Topic:organizationA.", // invalid regex just to show that the match is a literal string
                null, // permission type
                false // hidden
        );
        assertTrue(entry.match("User", "CN=p_user1_s", "*", AclOperation.READ, "Topic:organizationA.topic1"));
        assertTrue(entry.match("User", "CN=p_user1_s", "*", AclOperation.READ, "Topic:organizationA.topic2"));
        assertTrue(entry.match("User", "CN=p_user1_s", "*", AclOperation.READ, "Topic:organizationA."));
        assertFalse(entry.match("User", "CN=p_user1_s", "*", AclOperation.READ, "Topic:organizationB.topic1"));
        assertFalse(entry.match("User", "CN=p_user1_s", "*", AclOperation.READ, "Topic:organizationA"));
        assertFalse(entry.match("User", "CN=p_user1_s", "*", AclOperation.READ, "Topic:AAAorganizationA."));
    }

    @Test
    public void testHostAndOperations() {
        final AivenAcl entry = new AivenAcl("User", "^alice$", "10.0.0.1", List.of(AclOperationType.Read),
            "^Topic:t$", null, null, null, null, false);
        assertTrue(entry.match("User", "alice", "10.0.0.1", AclOperation.READ, "Topic:t"));
        assertFalse(entry.match("User", "alice", "10.0.0.2", AclOperation.READ, "Topic:t"));
        assertFalse(entry.match("User", "alice", "10.0.0.1", AclOperation.WRITE, "Topic:t"));
        assertFalse(entry.match("User", "bob", "10.0.0.1", AclOperation.READ, "Topic:t"));
    }

    private static AivenAcl aclWithHost(final String host) {
        return new AivenAcl("User", "^x$", host, "^Read$", "^Topic:a$", null, null, null, null, false);
    }

    @Test
    public void testCidrHostMatch() {
        assertTrue(aclWithHost("10.0.0.0/8").hostMatch("10.1.2.3"));
        assertFalse(aclWithHost("10.0.0.0/8").hostMatch("11.1.2.3"));
        assertTrue(aclWithHost("192.168.1.0/25").hostMatch("192.168.1.127"));
        assertFalse(aclWithHost("192.168.1.0/25").hostMatch("192.168.1.128"));
        assertTrue(aclWithHost("0.0.0.0/0").hostMatch("1.2.3.4"));
        assertTrue(aclWithHost("1.2.3.4/32").hostMatch("1.2.3.4"));
        assertTrue(aclWithHost("2001:db8::/32").hostMatch("2001:db8:1::1"));
        assertFalse(aclWithHost("2001:db8::/32").hostMatch("2001:db9::1"));
        assertFalse(aclWithHost("2001:db8::/32").hostMatch("10.0.0.1"));
        assertFalse(aclWithHost("10.0.0.0/8").hostMatch("example.com"));
    }

    @Test
    public void testInvalidCidrNeverMatches() {
        assertFalse(aclWithHost("10.0.0.0/33").hostMatch("10.0.0.1"));
        assertFalse(aclWithHost("10.0.0.0/").hostMatch("10.0.0.1"));
        assertFalse(aclWithHost("example.com/8").hostMatch("10.0.0.1"));
        assertFalse(aclWithHost("10.0.0.0/-1").hostMatch("10.0.0.1"));
        assertFalse(aclWithHost("10/8").hostMatch("0.0.0.10"));
        assertFalse(aclWithHost("1.2.3/8").hostMatch("1.2.0.3"));
        assertFalse(aclWithHost("999.1.1.1/8").hostMatch("999.1.1.1"));
        assertFalse(aclWithHost("::ffff:10.0.0.0/104").hostMatch("10.0.0.1"));
    }

    @Test
    public void testValidateHost() {
        aclWithHost("10.0.0.0/8").validateHost();
        aclWithHost("*").validateHost();
        aclWithHost("10.0.0.1").validateHost();
        for (final String bad : new String[] {"10.0.0.0/33", "10/8", "999.1.1.1/8", "a/8"}) {
            assertThrows(
                IllegalArgumentException.class, () -> aclWithHost(bad).validateHost());
        }
    }

    @Test
    public void testResourcePatternQuotesPrincipalCaptureGroups() {
        final AivenAcl entry = new AivenAcl(
            "User",
            "^tenant-([^/]+)$",
            "*",
            "^Read$",
            null,
            "^Topic:$1-.*$",
            null,
            null,
            null,
            false
        );

        assertTrue(entry.match("User", "tenant-a", "*", AclOperation.READ, "Topic:a-ok"));
        assertFalse(entry.match("User", "tenant-a", "*", AclOperation.READ, "Topic:b-ok"));
        // Regex metacharacters in the principal must not widen the resource pattern
        assertFalse(entry.match("User", "tenant-a|.*", "*", AclOperation.READ, "Topic:other-secret"));
        assertFalse(entry.match("User", "tenant-.*", "*", AclOperation.READ, "Topic:other-secret"));
    }

    @Test
    public void testResourcePatternQuotesNamedCaptureGroups() {
        final AivenAcl entry = new AivenAcl(
            "User",
            "^CN=p_(?<username>[^/]+)_s$",
            "*",
            "^Read$",
            null,
            "^Topic:p_${username}_s\\$",
            null,
            null,
            null,
            false
        );

        assertTrue(entry.match("User", "CN=p_user1_s", "*", AclOperation.READ, "Topic:p_user1_s"));
        assertFalse(entry.match("User", "CN=p_a.*_s", "*", AclOperation.READ, "Topic:p_user2_s"));
    }

    @Test
    public void testResourcePatternWithInvalidRegexFailsClosed() {
        final AivenAcl entry = new AivenAcl(
            "User",
            "^tenant-(.+)$",
            "*",
            "^Read$",
            null,
            "^Topic:$1[",
            null,
            null,
            null,
            false
        );

        assertFalse(entry.match("User", "tenant-a", "*", AclOperation.READ, "Topic:a"));
    }
}
