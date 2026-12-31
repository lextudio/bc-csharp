namespace Org.BouncyCastle.Cbor.C509;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;

/// <summary>A single C509 extension (Section 3.1.10 of draft-ietf-cose-cbor-encoded-cert-21):</summary>
/// <remarks>
/// <code>
/// Extension = ( ( extensionID: int, extensionValue: Defined ) //
///               ( extensionID: ~oid, extensionValue: bytes / [ bytes ] ) )
/// </code>
/// For the int-coded form the absolute value of the int is the C509 Extensions
/// Registry value, the sign carries criticality (negative for critical), and the value
/// is the specific CBOR encoding of Section 3.3. For the generic form the value is the
/// extnValue OCTET STRING value field, wrapped in a single element array when the
/// extension is critical.
/// <para>
/// Both forms materialize the DER encoding of the extension value at construction, so
/// an instance always answers <see cref="C509Extension.ExtnId"/> and <see cref="C509Extension.ExtnValue"/>
/// regardless of the wire form used.
/// </para><para>
/// A natively signed certificate may also carry an extensionID the registry does not
/// define. Such an extension reports the int as its registry value and a stand-in
/// object identifier (see <see cref="C509UnregisteredCodes"/>) as its extnId; its value has
/// no DER form, so <see cref="C509Extension.ExtnValue"/> returns the encoding of the CBOR item that
/// followed the int.</para>
/// </remarks>
public partial class C509Extension {
	private readonly long? registryValue;

	private readonly DerObjectIdentifier oid;

	private readonly bool critical;

	private readonly byte[] cborValue;

	private readonly byte[] extnValue;

	internal C509Extension(long? registryValue, DerObjectIdentifier oid, bool critical, byte[] cborValue, byte[] extnValue) {
		this.registryValue = registryValue;
		this.oid = oid;
		this.critical = critical;
		this.cborValue = cborValue;
		this.extnValue = extnValue;
	}

	/// <summary>
	/// Return the C509 Extensions Registry value when this extension is carried in the
	/// int-coded form, or null when it uses the generic ~oid form.
	/// </summary>
	public virtual long? RegistryValue {
		get {
			return registryValue;
		}
	}

	/// <summary>Return true if the extension is critical.</summary>
	public virtual bool IsCritical {
		get {
			return critical;
		}
	}

	/// <summary>
	/// Return the extension's object identifier - resolved from the registry for the
	/// int-coded form.
	/// </summary>
	public virtual DerObjectIdentifier ExtnId {
		get {
			return oid;
		}
	}

	/// <summary>
	/// Return the DER encoding of the extension value (the extnValue OCTET STRING
	/// value field).
	/// </summary>
	public virtual byte[] ExtnValue {
		get {
			return Arrays.Clone(extnValue);
		}
	}

	/// <summary>
	/// Return the CBOR item carrying the extension value in the int-coded form, or
	/// null for the generic form.
	/// </summary>
	internal virtual byte[] GetCborValue() {
		return cborValue;
	}
}
