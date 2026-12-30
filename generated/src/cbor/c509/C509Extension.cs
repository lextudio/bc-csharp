namespace Org.BouncyCastle.Cbor.C509;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;

/*
 * A single C509 extension (Section 3.1.10 of draft-ietf-cose-cbor-encoded-cert-21):
 * <pre>
 * Extension = ( ( extensionID: int, extensionValue: Defined ) //
 *               ( extensionID: ~oid, extensionValue: bytes / [ bytes ] ) )
 * </pre>
 * For the int-coded form the absolute value of the int is the C509 Extensions
 * Registry value, the sign carries criticality (negative for critical), and the value
 * is the specific CBOR encoding of Section 3.3. For the generic form the value is the
 * extnValue OCTET STRING value field, wrapped in a single element array when the
 * extension is critical.
 * <p>
 * Both forms materialize the DER encoding of the extension value at construction, so
 * an instance always answers {@link #getExtnId()} and {@link #getExtnValue()}
 * regardless of the wire form used.
 * <p>
 * A natively signed certificate may also carry an extensionID the registry does not
 * define. Such an extension reports the int as its registry value and a stand-in
 * object identifier (see {@link C509UnregisteredCodes}) as its extnId; its value has
 * no DER form, so {@link #getExtnValue()} returns the encoding of the CBOR item that
 * followed the int.
 */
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

	/*
	 * Return the C509 Extensions Registry value when this extension is carried in the
	 * int-coded form, or null when it uses the generic ~oid form.
	 */
	public virtual long? GetRegistryValue() {
		return registryValue;
	}

	/*
	 * Return true if the extension is critical.
	 */
	public virtual bool IsCritical() {
		return critical;
	}

	/*
	 * Return the extension's object identifier - resolved from the registry for the
	 * int-coded form.
	 */
	public virtual DerObjectIdentifier GetExtnId() {
		return oid;
	}

	/*
	 * Return the DER encoding of the extension value (the extnValue OCTET STRING
	 * value field).
	 */
	public virtual byte[] GetExtnValue() {
		return Arrays.Clone(extnValue);
	}

	/*
	 * Return the CBOR item carrying the extension value in the int-coded form, or
	 * null for the generic form.
	 */
	internal virtual byte[] GetCborValue() {
		return cborValue;
	}
}
