// SPDX-FileCopyrightText: 2026 Dédale Solutions
// SPDX-License-Identifier: EUPL-1.2
package arckit.arcauth.domain.port;

import arckit.arcauth.domain.model.TokenClaims;

/**
 * Signe les revendications sous forme de jeton compact.
 */
public interface TokenSignerPort {

    String sign(TokenClaims claims);
}
