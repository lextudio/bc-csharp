namespace Org.BouncyCastle.Tls.Crypto.Impl;

using Org.BouncyCastle.Sharpen;
using AlgorithmIdentifier = Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using MLDsaParameters = Org.BouncyCastle.Crypto.Parameters.MLDsaParameters;
using INistObjectIdentifiers = Org.BouncyCastle.Asn1.Nist.INistObjectIdentifiers;
using SignatureScheme = Org.BouncyCastle.Tls.SignatureScheme;
using SlhDsaParameters = Org.BouncyCastle.Crypto.Parameters.SlhDsaParameters;

public partial class PqcUtilities {
	public static DerObjectIdentifier GetMLDsaObjectidentifier(int signatureScheme) {
		switch (signatureScheme) {
		case SignatureScheme.mldsa44:
			return INistObjectIdentifiers.id_ml_dsa_44;
		case SignatureScheme.mldsa65:
			return INistObjectIdentifiers.id_ml_dsa_65;
		case SignatureScheme.mldsa87:
			return INistObjectIdentifiers.id_ml_dsa_87;
		default:
			throw new System.ArgumentException();
		}
	}

	public static int GetMLDsaSignatureScheme(MLDsaParameters parameters) {
		if (MLDsaParameters.ml_dsa_44 == parameters) {
			return SignatureScheme.mldsa44;
		}
		if (MLDsaParameters.ml_dsa_65 == parameters) {
			return SignatureScheme.mldsa65;
		}
		if (MLDsaParameters.ml_dsa_87 == parameters) {
			return SignatureScheme.mldsa87;
		}
		throw new System.ArgumentException();
	}

	public static DerObjectIdentifier GetSlhDsaObjectidentifier(int signatureScheme) {
		switch (signatureScheme) {
		case SignatureScheme.DRAFT_slhdsa_sha2_128s:
			return INistObjectIdentifiers.id_slh_dsa_sha2_128s;
		case SignatureScheme.DRAFT_slhdsa_sha2_128f:
			return INistObjectIdentifiers.id_slh_dsa_sha2_128f;
		case SignatureScheme.DRAFT_slhdsa_sha2_192s:
			return INistObjectIdentifiers.id_slh_dsa_sha2_192s;
		case SignatureScheme.DRAFT_slhdsa_sha2_192f:
			return INistObjectIdentifiers.id_slh_dsa_sha2_192f;
		case SignatureScheme.DRAFT_slhdsa_sha2_256s:
			return INistObjectIdentifiers.id_slh_dsa_sha2_256s;
		case SignatureScheme.DRAFT_slhdsa_sha2_256f:
			return INistObjectIdentifiers.id_slh_dsa_sha2_256f;
		case SignatureScheme.DRAFT_slhdsa_shake_128s:
			return INistObjectIdentifiers.id_slh_dsa_shake_128s;
		case SignatureScheme.DRAFT_slhdsa_shake_128f:
			return INistObjectIdentifiers.id_slh_dsa_shake_128f;
		case SignatureScheme.DRAFT_slhdsa_shake_192s:
			return INistObjectIdentifiers.id_slh_dsa_shake_192s;
		case SignatureScheme.DRAFT_slhdsa_shake_192f:
			return INistObjectIdentifiers.id_slh_dsa_shake_192f;
		case SignatureScheme.DRAFT_slhdsa_shake_256s:
			return INistObjectIdentifiers.id_slh_dsa_shake_256s;
		case SignatureScheme.DRAFT_slhdsa_shake_256f:
			return INistObjectIdentifiers.id_slh_dsa_shake_256f;
		default:
			throw new System.ArgumentException();
		}
	}

	public static int GetSlhDsaSignatureScheme(SlhDsaParameters parameters) {
		if (SlhDsaParameters.slh_dsa_sha2_128s == parameters) {
			return SignatureScheme.DRAFT_slhdsa_sha2_128s;
		}
		if (SlhDsaParameters.slh_dsa_sha2_128f == parameters) {
			return SignatureScheme.DRAFT_slhdsa_sha2_128f;
		}
		if (SlhDsaParameters.slh_dsa_sha2_192s == parameters) {
			return SignatureScheme.DRAFT_slhdsa_sha2_192s;
		}
		if (SlhDsaParameters.slh_dsa_sha2_192f == parameters) {
			return SignatureScheme.DRAFT_slhdsa_sha2_192f;
		}
		if (SlhDsaParameters.slh_dsa_sha2_256s == parameters) {
			return SignatureScheme.DRAFT_slhdsa_sha2_256s;
		}
		if (SlhDsaParameters.slh_dsa_sha2_256f == parameters) {
			return SignatureScheme.DRAFT_slhdsa_sha2_256f;
		}
		if (SlhDsaParameters.slh_dsa_shake_128s == parameters) {
			return SignatureScheme.DRAFT_slhdsa_shake_128s;
		}
		if (SlhDsaParameters.slh_dsa_shake_128f == parameters) {
			return SignatureScheme.DRAFT_slhdsa_shake_128f;
		}
		if (SlhDsaParameters.slh_dsa_shake_192s == parameters) {
			return SignatureScheme.DRAFT_slhdsa_shake_192s;
		}
		if (SlhDsaParameters.slh_dsa_shake_192f == parameters) {
			return SignatureScheme.DRAFT_slhdsa_shake_192f;
		}
		if (SlhDsaParameters.slh_dsa_shake_256s == parameters) {
			return SignatureScheme.DRAFT_slhdsa_shake_256s;
		}
		if (SlhDsaParameters.slh_dsa_shake_256f == parameters) {
			return SignatureScheme.DRAFT_slhdsa_shake_256f;
		}
		throw new System.ArgumentException();
	}

	public static bool SupportsMLDsa(AlgorithmIdentifier pubKeyAlgID, DerObjectIdentifier mlDsaAlgOid) {
		return HasOidWithNullParameters(pubKeyAlgID, mlDsaAlgOid);
	}

	public static bool SupportsSlhDsa(AlgorithmIdentifier pubKeyAlgID, DerObjectIdentifier slhDsaAlgOid) {
		return HasOidWithNullParameters(pubKeyAlgID, slhDsaAlgOid);
	}

	private static bool HasOidWithNullParameters(AlgorithmIdentifier algID, DerObjectIdentifier algOid) {
		return algID.Algorithm.Equals(algOid) && algID.Parameters == null;
	}
}
