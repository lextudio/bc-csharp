namespace Org.BouncyCastle.Asn1.X509;

using Org.BouncyCastle.Sharpen;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using X500Name = Org.BouncyCastle.Asn1.X500.X500Name;

/// <summary>
/// Validator for the CRL scope rules of RFC 5280 sec. 6.3.3: the (b)(1) cRLIssuer check, the
/// (b)(2) issuing distribution point checks, the (c) delta CRL consistency checks and the (d)
/// reasons intersection. The methods work purely on ASN.1 structures so the JCA cert path
/// implementations in the provider and in the PKIX revocation checker can share them - the
/// scope analogue of <see cref="NameConstraintChecker"/>.
/// </summary>
public partial class PkixcrlValidator {
	/// <summary>A reasons mask asserting all revocation reasons.</summary>
	public const int AllReasons = ReasonFlags.AACompromise | ReasonFlags.AffiliationChanged | ReasonFlags.CACompromise | ReasonFlags.CertificateHold | ReasonFlags.CessationOfOperation | ReasonFlags.KeyCompromise | ReasonFlags.PrivilegeWithdrawn | ReasonFlags.Unused | ReasonFlags.Superseded;

	/// <summary>
	/// Return true if <see cref="PkixcrlValidator.CheckDistributionPointName"/> will need the CRL issuer name for the
	/// passed in issuing distribution point - i.e. its distribution point name is relative to
	/// the CRL issuer.
	/// </summary>
	public static bool RequiresCRLIssuer(IssuingDistributionPoint idp) {
		return idp != null && idp.DistributionPoint != null && idp.DistributionPoint.Type == DistributionPointName.NameRelativeToCrlIssuer;
	}

	/// <summary>
	/// Return true if <see cref="PkixcrlValidator.CheckDistributionPointName"/> will need the certificate issuer name
	/// for the passed in issuing distribution point and distribution point - i.e. the DP name is
	/// relative to the CRL issuer and the DP carries no cRLIssuer to resolve it against.
	/// </summary>
	public static bool RequiresCertificateIssuer(IssuingDistributionPoint idp, DistributionPoint dp) {
		return idp != null && idp.DistributionPoint != null && dp.GetDistributionPoint() != null && dp.GetDistributionPoint().Type == DistributionPointName.NameRelativeToCrlIssuer && dp.CrlIssuer == null;
	}

	/// <summary>
	/// RFC 5280 sec. 6.3.3 (b)(2)(i): if the distribution point name is present in the IDP CRL
	/// extension and the distribution field is present in the DP, verify that one of the names
	/// in the IDP matches one of the names in the DP; if the distribution field is omitted from
	/// the DP, verify that one of the names in the IDP matches one of the names in the cRLIssuer
	/// field of the DP.
	/// </summary>
	/// <param name="idp">the CRL's issuing distribution point (may be null - no checks apply).</param>
	/// <param name="dp">the distribution point from the certificate.</param>
	/// <param name="crlIssuer">the CRL issuer name; only required when <see cref="PkixcrlValidator.RequiresCRLIssuer"/>.</param>
	/// <param name="certIssuer">
	/// the certificate issuer name; only required when <see cref="PkixcrlValidator.RequiresCertificateIssuer"/>.
	/// </param>
	/// <exception cref="CrlValidatorException">if no match is found or the DP is malformed.</exception>
	public static void CheckDistributionPointName(IssuingDistributionPoint idp, DistributionPoint dp, X500Name crlIssuer, X500Name certIssuer) {
		if (idp == null || idp.DistributionPoint == null) {
			return;
		}
		// make list of names
		DistributionPointName dpName = idp.DistributionPoint;
		List<object> names = new ArrayList<object>();
		if (dpName.Type == DistributionPointName.FullName) {
			GeneralName[] genNames = GeneralNames.GetInstance(dpName.Name).Names;
			for (int j = 0; j < genNames.Length; j++) {
				names.Add(genNames[j]);
			}
		}
		if (dpName.Type == DistributionPointName.NameRelativeToCrlIssuer) {
			Asn1Sequence seq = Asn1Sequence.GetInstance(crlIssuer.ToAsn1Object());
			int count = seq.Count;
			Asn1EncodableVector vec = new Asn1EncodableVector(count + 1);
			for (int i = 0; i < count; ++i) {
				vec.Add(seq.GetObjectAt(i));
			}
			vec.Add(dpName.Name);
			names.Add(new GeneralName(X500Name.GetInstance(new DerSequence(vec))));
		}
		bool matches = false;
		// verify that one of the names in the IDP matches one of the names in the DP
		if (dp.GetDistributionPoint() != null) {
			dpName = dp.GetDistributionPoint();
			GeneralName[] genNames = null;
			if (dpName.Type == DistributionPointName.FullName) {
				genNames = GeneralNames.GetInstance(dpName.Name).Names;
			}
			if (dpName.Type == DistributionPointName.NameRelativeToCrlIssuer) {
				if (dp.CrlIssuer != null) {
					genNames = dp.CrlIssuer.Names;
				}
				else {
					genNames = new GeneralName[] { new GeneralName(certIssuer) };
				}
				for (int j = 0; j < genNames.Length; j++) {
					Asn1Sequence seq = Asn1Sequence.GetInstance(genNames[j].Name.ToAsn1Object());
					int count = seq.Count;
					Asn1EncodableVector vec = new Asn1EncodableVector(count + 1);
					for (int i = 0; i < count; ++i) {
						vec.Add(seq.GetObjectAt(i));
					}
					vec.Add(dpName.Name);
					genNames[j] = new GeneralName(X500Name.GetInstance(new DerSequence(vec)));
				}
			}
			if (genNames != null) {
				for (int j = 0; j < genNames.Length; j++) {
					if (names.Contains(genNames[j])) {
						matches = true;
						break;
					}
				}
			}
			if (!matches) {
				// github #800: include the conflicting names so operators can see which CRL
				// was returned for which cert DP.
				throw new CrlValidatorException("No match for certificate CRL issuing distribution point name to cRLIssuer CRL distribution point." + " cert DP names: " + Arrays.AsList<GeneralName>(genNames) + "; CRL IDP names: " + names);
			}
		}
		else {
			if (dp.CrlIssuer == null) {
				throw new CrlValidatorException("Either the cRLIssuer or the distributionPoint field must " + "be contained in DistributionPoint.");
			}
			GeneralName[] genNames = dp.CrlIssuer.Names;
			for (int j = 0; j < genNames.Length; j++) {
				if (names.Contains(genNames[j])) {
					matches = true;
					break;
				}
			}
			if (!matches) {
				// github #800: include the conflicting names so operators can see which CRL
				// was returned for which cert cRLIssuer.
				throw new CrlValidatorException("No match for certificate CRL issuing distribution point name to cRLIssuer CRL distribution point." + " cert cRLIssuer names: " + Arrays.AsList<GeneralName>(genNames) + "; CRL IDP names: " + names);
			}
		}
	}

	/// <summary>
	/// RFC 5280 sec. 6.3.3 (b)(2)(ii)-(iv): the onlyContainsUserCerts, onlyContainsCACerts and
	/// onlyContainsAttributeCerts checks.
	/// </summary>
	/// <param name="idp">the CRL's issuing distribution point (may be null - no checks apply).</param>
	/// <param name="certBasicConstraints">the certificate's basic constraints extension, null if absent.</param>
	/// <param name="isCertificate">true for a public key certificate, false for an attribute certificate.</param>
	/// <exception cref="CrlValidatorException">if the certificate is outside the CRL's asserted scope.</exception>
	public static void CheckOnlyContains(IssuingDistributionPoint idp, BasicConstraints certBasicConstraints, bool isCertificate) {
		if (idp == null) {
			return;
		}
		if (isCertificate) {
			// (b) (2) (ii)
			if (idp.OnlyContainsUserCerts && (certBasicConstraints != null && certBasicConstraints.IsCA)) {
				throw new CrlValidatorException("CA Cert CRL only contains user certificates.");
			}
			// (b) (2) (iii)
			if (idp.OnlyContainsCACerts && (certBasicConstraints == null || !certBasicConstraints.IsCA)) {
				throw new CrlValidatorException("End CRL only contains CA certificates.");
			}
		}
		// (b) (2) (iv)
		if (idp.OnlyContainsAttributeCerts) {
			throw new CrlValidatorException("onlyContainsAttributeCerts boolean is asserted.");
		}
	}

	/// <summary>
	/// RFC 5280 sec. 6.3.3 (b)(1), cRLIssuer present in the DP: verify that the issuer field in
	/// the complete CRL matches cRLIssuer in the DP and that the CRL is an indirect CRL.
	/// </summary>
	/// <param name="dp">the distribution point, with a cRLIssuer field present.</param>
	/// <param name="crlIssuerEncoded">the DER encoding of the CRL's issuer name.</param>
	/// <param name="isIndirect">whether the CRL's issuing distribution point asserts indirectCRL.</param>
	/// <exception cref="CrlValidatorException">if the issuer does not match or the CRL is not indirect.</exception>
	public static void CheckCRLIssuer(DistributionPoint dp, byte[] crlIssuerEncoded, bool isIndirect) {
		bool matchIssuer = false;
		GeneralName[] genNames = dp.CrlIssuer.Names;
		for (int j = 0; j < genNames.Length; j++) {
			if (genNames[j].TagNo == GeneralName.DirectoryName) {
				try {
					if (global::Org.BouncyCastle.Utilities.Arrays.AreEqual(genNames[j].Name.ToAsn1Object().GetEncoded(), crlIssuerEncoded)) {
						matchIssuer = true;
					}
				}
				catch (System.IO.IOException e) {
					throw new CrlValidatorException("CRL issuer information from distribution point cannot be decoded.", e);
				}
			}
		}
		if (matchIssuer && !isIndirect) {
			throw new CrlValidatorException("Distribution point contains cRLIssuer field but CRL is not indirect.");
		}
		if (!matchIssuer) {
			throw new CrlValidatorException("CRL issuer of CRL does not match CRL issuer of distribution point.");
		}
	}

	/// <summary>
	/// RFC 5280 sec. 6.3.3 (c)(2): the complete CRL and delta CRL must carry matching issuing
	/// distribution point extensions (or both omit them).
	/// </summary>
	/// <exception cref="CrlValidatorException">if the issuing distribution points do not match.</exception>
	public static void CheckDeltaIssuingDistributionPoint(IssuingDistributionPoint completeIDP, IssuingDistributionPoint deltaIDP) {
		bool match = false;
		if (completeIDP == null) {
			if (deltaIDP == null) {
				match = true;
			}
		}
		else {
			if (completeIDP.Equals(deltaIDP)) {
				match = true;
			}
		}
		if (!match) {
			throw new CrlValidatorException("Issuing distribution point extension from delta CRL and complete CRL does not match.");
		}
	}

	/// <summary>
	/// RFC 5280 sec. 6.3.3 (c)(3): the complete CRL and delta CRL must both carry an authority
	/// key identifier, and the two must match.
	/// </summary>
	/// <exception cref="CrlValidatorException">if either key identifier is absent or they do not match.</exception>
	public static void CheckDeltaAuthorityKeyIdentifiers(Asn1Object completeKeyIdentifier, Asn1Object deltaKeyIdentifier) {
		if (completeKeyIdentifier == null) {
			throw new CrlValidatorException("CRL authority key identifier is null.");
		}
		if (deltaKeyIdentifier == null) {
			throw new CrlValidatorException("Delta CRL authority key identifier is null.");
		}
		if (!completeKeyIdentifier.Equals(deltaKeyIdentifier)) {
			throw new CrlValidatorException("Delta CRL authority key identifier does not match complete CRL authority key identifier.");
		}
	}

	/// <summary>
	/// RFC 5280 sec. 6.3.3 (i)/(j): whether a CRL entry's revocation takes effect for the
	/// validation date - it does when the date is not before the entry's revocation date, and
	/// additionally, whatever the dates, for the unspecified, keyCompromise, cACompromise and
	/// aACompromise reasons.
	/// </summary>
	/// <param name="validDate">the date validation is being performed for.</param>
	/// <param name="revocationDate">the CRL entry's revocation date.</param>
	/// <param name="reasonCodeValue">the entry's <see cref="CrlReason"/> code, <see cref="CrlReason.Unspecified"/> if absent.</param>
	/// <returns>true if the certificate is to be treated as revoked at validDate.</returns>
	public static bool IsRevocationEffective(Date validDate, Date revocationDate, int reasonCodeValue) {
		return !(validDate.GetTime() < revocationDate.GetTime()) || reasonCodeValue == CrlReason.Unspecified || reasonCodeValue == CrlReason.KeyCompromise || reasonCodeValue == CrlReason.CACompromise || reasonCodeValue == CrlReason.AACompromise;
	}

	/// <summary>
	/// RFC 5280 sec. 6.3.3 (d)(1)-(d)(4): intersect the reasons asserted by the CRL's issuing
	/// distribution point and the certificate's distribution point; absent reasons are
	/// interpreted as all reasons.
	/// </summary>
	/// <returns>the intersected <see cref="ReasonFlags"/> reasons.</returns>
	public static int IntersectReasons(IssuingDistributionPoint idp, DistributionPoint dp) {
		int idpFlags = AllReasons;
		if (idp != null && idp.OnlySomeReasons != null) {
			idpFlags = idp.OnlySomeReasons.IntValue();
		}
		int dpFlags = AllReasons;
		if (dp.Reasons != null) {
			dpFlags = dp.Reasons.IntValue();
		}
		return idpFlags & dpFlags;
	}
}
