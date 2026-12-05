// SPDX-FileCopyrightText: 2026 Dédale Solutions
// SPDX-License-Identifier: EUPL-1.2
package arckit.arcauth.domain.service;

import arckit.arcauth.domain.model.Role;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;

class RoleMapperTest {

    private final RoleMapper mapper = new RoleMapper("arc-admins", "arc-publishers", "arc-readers");

    @Test
    void mapsEachGroupToItsRole() {
        assertThat(mapper.rolesFor(Set.of("arc-publishers"))).containsExactly(Role.ARC_PUBLISHER);
        assertThat(mapper.rolesFor(Set.of("arc-readers"))).containsExactly(Role.ARC_READER);
        assertThat(mapper.rolesFor(Set.of("arc-admins"))).containsExactly(Role.ARC_ADMIN);
    }

    @Test
    void combinesRolesInEnumOrder() {
        assertThat(mapper.rolesFor(List.of("arc-readers", "arc-admins")))
                .containsExactly(Role.ARC_ADMIN, Role.ARC_READER);
    }

    @Test
    void ignoresCaseAndUnknownGroups() {
        assertThat(mapper.rolesFor(Set.of("ARC-Admins", "finance"))).containsExactly(Role.ARC_ADMIN);
    }

    @Test
    void returnsNothingWithoutMatchingGroup() {
        assertThat(mapper.rolesFor(Set.of("finance"))).isEmpty();
        assertThat(mapper.rolesFor(Set.of())).isEmpty();
        assertThat(mapper.rolesFor(null)).isEmpty();
    }

    @Test
    void blankGroupNameNeverMatches() {
        RoleMapper unconfigured = new RoleMapper("arc-admins", "", null);
        assertThat(unconfigured.rolesFor(Set.of(""))).isEmpty();
    }

    private final RoleMapper withOwners = new RoleMapper("arc-admins", "arc-publishers", "arc-readers", "arc-owner-");

    @Test
    void ownerGroupsGiveTheOwnerRoleAndTheProductPerimeter() {
        Set<String> groups = Set.of("arc-owner-paie", "ARC-OWNER-compta", "arc-readers", "finance");

        assertThat(withOwners.rolesFor(groups)).containsExactly(Role.ARC_READER, Role.ARC_OWNER);
        assertThat(withOwners.productsFor(groups)).containsExactly("compta", "paie");
    }

    @Test
    void ownerGroupWithoutProductNameGivesNothing() {
        assertThat(withOwners.rolesFor(Set.of("arc-owner-", "arc-owner-  "))).isEmpty();
        assertThat(withOwners.productsFor(Set.of("arc-owner-"))).isEmpty();
    }

    @Test
    void ownerRoleIsDisabledWithoutPrefix() {
        assertThat(mapper.rolesFor(Set.of("arc-owner-paie"))).isEmpty();
        assertThat(mapper.productsFor(Set.of("arc-owner-paie"))).isEmpty();
        assertThat(new RoleMapper("a", "b", "c", "").productsFor(Set.of("arc-owner-paie"))).isEmpty();
    }

    @Test
    void operatorGroupGivesTheOperatorRoleOnlyWhenConfigured() {
        RoleMapper withOperator = new RoleMapper("arc-admins", "arc-publishers", "arc-readers", "", "arc-operators");

        assertThat(withOperator.rolesFor(Set.of("ARC-Operators"))).containsExactly(Role.ARC_OPERATOR);
        assertThat(mapper.rolesFor(Set.of("arc-operators"))).isEmpty();
    }

    @Test
    void productsForHandlesNoGroups() {
        assertThat(withOwners.productsFor(null)).isEmpty();
        assertThat(withOwners.productsFor(Set.of())).isEmpty();
    }
}
