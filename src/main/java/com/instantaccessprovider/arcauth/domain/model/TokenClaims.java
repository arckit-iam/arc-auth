// SPDX-FileCopyrightText: 2026 Dédale Solutions
// SPDX-License-Identifier: EUPL-1.2
package com.instantaccessprovider.arcauth.domain.model;

import java.time.Instant;
import java.util.List;

/**
 * Revendications du jeton à signer.
 *
 * @param issuer    émetteur ({@code iss})
 * @param subject   identifiant de l'utilisateur ({@code sub})
 * @param audience  audience ({@code aud})
 * @param issuedAt  émission ({@code iat})
 * @param notBefore début de validité ({@code nbf})
 * @param expiresAt expiration ({@code exp})
 * @param tokenId   identifiant unique du jeton ({@code jti})
 * @param name      nom complet ({@code name}), éventuellement nul
 * @param roles     rôles ARC ({@code roles})
 * @param products  produits dont l'utilisateur est responsable ({@code products}), vide hors rôle {@code ARC_OWNER}
 */
public record TokenClaims(
        String issuer,
        String subject,
        String audience,
        Instant issuedAt,
        Instant notBefore,
        Instant expiresAt,
        String tokenId,
        String name,
        List<String> roles,
        List<String> products) {

    public TokenClaims {
        roles = roles == null ? List.of() : List.copyOf(roles);
        products = products == null ? List.of() : List.copyOf(products);
    }

    /** Jeton sans périmètre de produits. */
    public TokenClaims(String issuer, String subject, String audience, Instant issuedAt, Instant notBefore,
            Instant expiresAt, String tokenId, String name, List<String> roles) {
        this(issuer, subject, audience, issuedAt, notBefore, expiresAt, tokenId, name, roles, List.of());
    }
}
