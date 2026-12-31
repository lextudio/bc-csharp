namespace Org.BouncyCastle.Asn1.X509;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerBitString = Org.BouncyCastle.Asn1.DerBitString;

/// <summary>
/// X.509 Section 9.8.4.
///
/// This extension may be used as a public-key certificate extension, a CRL extension or an AVL extension.
/// This alternative signature shall be created by the issuer using its alternative private key, and it shall be verified using the
/// alternative public key of the issuer.
/// </summary>
/// <remarks>
/// <code>
/// altSignatureValue EXTENSION ::= {
///     SYNTAX AltSignatureValue
///     IDENTIFIED BY id-ce-altSignatureValue }
///
/// AltSignatureValue ::= BIT STRING
/// </code>
/// This extension can only be created by a signer holding a multiple cryptographic algorithms public-key certificate. When
/// creating the alternative digital signature on an issued public-key certificate or CRL, the signer shall use its alternative
/// private key.
///
/// The procedures for creating and validating alternative digital signatures are specified in:
/// <list type="bullet">
/// <item><description>clause 7.2.2 for public-key certificates;</description></item>
/// <item><description>clause 7.10.3 for CRLs: and</description></item>
/// <item><description>clause 11.4 for AVLs.</description></item>
/// </list>
/// </remarks>
public partial class AltSignatureValue : Asn1Encodable {
	private readonly DerBitString signature;

	public static AltSignatureValue GetInstance(Asn1TaggedObject obj, bool @explicit) {
		return GetInstance(DerBitString.GetInstance(obj, @explicit));
	}

	public static AltSignatureValue GetInstance(object obj) {
		if (obj is AltSignatureValue) {
			return (AltSignatureValue)obj;
		}
		else if (obj != null) {
			return new AltSignatureValue(DerBitString.GetInstance(obj));
		}
		return null;
	}

	public static AltSignatureValue FromExtensions(global::Org.BouncyCastle.Asn1.X509.X509Extensions extensions) {
		Extensions extensions_ = Extensions.GetInstance(extensions);
		return GetInstance(Extensions.GetExtensionParsedValue(extensions_, Extension.altSignatureValue));
	}

	private AltSignatureValue(DerBitString signature) {
		if (signature.PadBits != 0) {
			throw new System.ArgumentException("signature BIT STRING not octet aligned");
		}
		this.signature = signature;
	}

	/// <summary>Base constructor.</summary>
	/// <param name="signature">a signature value, based on the enclosing certificate.</param>
	public AltSignatureValue(byte[] signature) {
		this.signature = new DerBitString(signature);
	}

	/// <summary>Return the alternate signature to verify the certificate.</summary>
	/// <returns>certificate's alternate signature.</returns>
	public virtual DerBitString Signature {
		get {
			return signature;
		}
	}

	public override Asn1Object ToAsn1Object() {
		return signature;
	}
}
