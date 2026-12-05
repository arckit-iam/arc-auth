// SPDX-FileCopyrightText: 2026 Dédale Solutions
// SPDX-License-Identifier: EUPL-1.2
package arckit.arcauth.domain.service;

import arckit.arcauth.domain.model.Role;

import java.util.ArrayList;
import java.util.Collection;
import java.util.EnumMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Déduit les rôles ARC à partir des groupes de l'annuaire. Les noms de groupes sont
 * comparés sans tenir compte de la casse.
 *
 * <p>Un groupe dont le nom commence par le préfixe des responsables (par exemple
 * {@code arc-owner-paie}) donne le rôle {@link Role#ARC_OWNER} et ajoute le produit
 * {@code paie} au périmètre de l'utilisateur.</p>
 */
public class RoleMapper {

    private final Map<Role, String> groupByRole = new EnumMap<>(Role.class);
    private final String ownerGroupPrefix;

    public RoleMapper(String adminGroup, String publisherGroup, String readerGroup) {
        this(adminGroup, publisherGroup, readerGroup, null);
    }

    /**
     * @param ownerGroupPrefix préfixe des groupes de responsables de produit ; vide ou nul : rôle désactivé
     */
    public RoleMapper(String adminGroup, String publisherGroup, String readerGroup, String ownerGroupPrefix) {
        this(adminGroup, publisherGroup, readerGroup, ownerGroupPrefix, null);
    }

    /**
     * @param operatorGroup groupe des opérateurs de la plateforme ({@link Role#ARC_OPERATOR}) ; vide ou nul : rôle
     *                      désactivé
     */
    public RoleMapper(String adminGroup, String publisherGroup, String readerGroup, String ownerGroupPrefix,
            String operatorGroup) {
        groupByRole.put(Role.ARC_ADMIN, normalize(adminGroup));
        groupByRole.put(Role.ARC_PUBLISHER, normalize(publisherGroup));
        groupByRole.put(Role.ARC_READER, normalize(readerGroup));
        groupByRole.put(Role.ARC_OPERATOR, normalize(operatorGroup));
        this.ownerGroupPrefix = normalize(ownerGroupPrefix);
    }

    /**
     * @return les rôles correspondant aux groupes, dans l'ordre de déclaration de {@link Role}
     */
    public List<Role> rolesFor(Collection<String> groups) {
        if (groups == null || groups.isEmpty()) {
            return List.of();
        }
        List<String> normalized = groups.stream().map(RoleMapper::normalize).toList();
        List<Role> roles = new ArrayList<>(groupByRole.entrySet().stream()
                .filter(e -> !e.getValue().isEmpty() && normalized.contains(e.getValue()))
                .map(Map.Entry::getKey)
                .toList());
        if (!productsFor(groups).isEmpty()) {
            roles.add(Role.ARC_OWNER);
        }
        return roles;
    }

    /**
     * @return les produits dont l'utilisateur est responsable, dans l'ordre alphabétique et sans doublon ;
     *         le nom est celui du groupe, sans le préfixe (la casse du groupe est conservée)
     */
    public List<String> productsFor(Collection<String> groups) {
        if (groups == null || groups.isEmpty() || ownerGroupPrefix.isEmpty()) {
            return List.of();
        }
        return groups.stream()
                .filter(g -> g != null && normalize(g).startsWith(ownerGroupPrefix))
                .map(g -> g.trim().substring(ownerGroupPrefix.length()).trim())
                .filter(product -> !product.isEmpty())
                .distinct()
                .sorted()
                .toList();
    }

    private static String normalize(String group) {
        return group == null ? "" : group.trim().toLowerCase(Locale.ROOT);
    }
}
