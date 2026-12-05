// SPDX-FileCopyrightText: 2026 Dédale Solutions
// SPDX-License-Identifier: EUPL-1.2
package arckit.arcauth.domain.model;

/**
 * Rôle applicatif ARC porté par le jeton (claim {@code roles}).
 */
public enum Role {
    ARC_ADMIN,
    ARC_PUBLISHER,
    ARC_READER,
    /** Administre les entreprises (registre arc-companies) sans accès à leurs données : voir arc-docs, document 18. */
    ARC_OPERATOR,
    /** Responsable d'un périmètre de produits : voir la claim {@code products}. */
    ARC_OWNER
}
