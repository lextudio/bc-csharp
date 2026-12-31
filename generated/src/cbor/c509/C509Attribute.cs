namespace Org.BouncyCastle.Cbor.C509;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;

/// <summary>
/// A single C509 certification request attribute (Section 4.3 of
/// draft-ietf-cose-cbor-encoded-cert-21):
/// </summary>
/// <remarks>
/// <code>
/// CRAttribute = ( ( attributeType: int, attributeValue: Defined ) //
///                 ( attributeType: ~oid, attributeValue: bytes ) )
/// </code>
/// The C509 CR Attributes Registry (Section 8.7) defines values 0 (extensionRequest),
/// 1 (challengePassword) and 2 (privateKeyPossessionStatement). For the generic ~oid
/// form the value byte string carries the DER encoding of the attribute values SET
/// (the RFC 2986 'values' field).
/// <para>
/// A natively signed request may also carry an int the registry does not define. Such
/// an attribute reports the value as its registry value, a stand-in object identifier
/// (see <see cref="C509UnregisteredCodes"/>) as its type, and the CBOR item that followed the
/// int as its value.</para>
/// </remarks>
public partial class C509Attribute {
	/// <summary>Extension Request (1.2.840.113549.1.9.14), RFC 2985.</summary>
	public const int ExtensionRequest = 0;

	/// <summary>Challenge Password (1.2.840.113549.1.9.7), RFC 2985.</summary>
	public const int ChallengePassword = 1;

	/// <summary>Private Key Possession Statement (1.3.6.1.4.1.22112.2.1), RFC 9883.</summary>
	public const int PrivateKeyPossessionStatement = 2;

	private readonly long? registryValue;

	private readonly DerObjectIdentifier oid;

	private readonly byte[] cborValue;

	internal C509Attribute(long? registryValue, DerObjectIdentifier oid, byte[] cborValue) {
		this.registryValue = registryValue;
		this.oid = oid;
		this.cborValue = cborValue;
	}

	internal static bool IsRegistered(long code) {
		return code >= ExtensionRequest && code <= PrivateKeyPossessionStatement;
	}

	/// <summary>
	/// Return the C509 CR Attributes Registry value when this attribute is carried in
	/// the int-coded form, or null when it uses the generic ~oid form.
	/// </summary>
	public virtual long? RegistryValue {
		get {
			return registryValue;
		}
	}

	/// <summary>
	/// Return the attribute's object identifier - resolved from the registry for the
	/// int-coded form.
	/// </summary>
	public virtual DerObjectIdentifier AttrType {
		get {
			return oid;
		}
	}

	/// <summary>Return the CBOR encoding of the attribute value item.</summary>
	public virtual byte[] ValueEncoding {
		get {
			return Arrays.Clone(cborValue);
		}
	}
}
