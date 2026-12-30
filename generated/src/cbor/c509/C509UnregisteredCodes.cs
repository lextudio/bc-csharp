namespace Org.BouncyCastle.Cbor.C509;

using Org.BouncyCastle.Sharpen;
using BCObjectIdentifiers = Org.BouncyCastle.Asn1.BC.BCObjectIdentifiers;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using Longs = Org.BouncyCastle.Utilities.Longs;

/*
 * Stand-in object identifiers for C509 integer codes that have no entry in the
 * registries of draft-ietf-cose-cbor-encoded-cert-21 Section 8, and so no object
 * identifier of their own.
 * <p>
 * The RDN attribute, extension, certificate policy, extended key usage and
 * certification request attribute registries take values of up to 63 bits, with the
 * ranges above the registered ones set aside for private and future use. A natively
 * signed (type 2) certificate or certification request may carry such a value, but the
 * ASN.1 types this package presents its contents through (X500Name, Extensions,
 * KeyPurposeId, PolicyInformation) are keyed on object identifiers. Each unregistered
 * code is therefore given a stand-in object identifier in the Bouncy Castle arc
 * {@link BCObjectIdentifiers#bc_c509}, one sub-arc per registry (RDN attributes 1,
 * extensions 2, certificate policies 3, extended key usages 4, certification request
 * attributes 5): a code N &gt;= 0 is { arc 0 N } and a code N &lt; 0 is { arc 1 -(N + 1) }.
 * <p>
 * The stand-ins apply to natively signed structures only. In one, an unregistered int
 * is read as its stand-in and a stand-in is written as its int; an extension or
 * certification request attribute under a stand-in has the CBOR item that followed the
 * int as its value, uninterpreted. A CBOR re-encoded X.509 structure (type 3) cannot
 * carry an unregistered code, as there is no X.509 form to reconstruct, and a stand-in
 * met while converting from X.509 is treated as any other unknown object identifier.
 * <p>
 * Two things follow from a code being unregistered: nothing checks that it was the one
 * intended, and the object identifier reported for it changes should a later revision
 * of the registry assign it.
 */
public sealed partial class C509UnregisteredCodes {
	// one sub-arc per registry, as laid out against BCObjectIdentifiers.bc_c509
	internal static readonly DerObjectIdentifier RDN_ATTRIBUTE = BCObjectIdentifiers.bc_c509.Branch("1");

	internal static readonly DerObjectIdentifier EXTENSION = BCObjectIdentifiers.bc_c509.Branch("2");

	internal static readonly DerObjectIdentifier CERTIFICATE_POLICY = BCObjectIdentifiers.bc_c509.Branch("3");

	internal static readonly DerObjectIdentifier EXTENDED_KEY_USAGE = BCObjectIdentifiers.bc_c509.Branch("4");

	internal static readonly DerObjectIdentifier CR_ATTRIBUTE = BCObjectIdentifiers.bc_c509.Branch("5");

	private static readonly BigInteger LONG_MAX = BigInteger.ValueOf(Long.MAX_VALUE);

	private C509UnregisteredCodes() {
	}

	/*
	 * Return the stand-in for an unregistered C509 RDN Attributes Registry value.
	 *
	 * @param code the registry value, 0 to 2^63 - 1.
	 * @throws IllegalArgumentException if the value is out of range or is registered.
	 */
	public static DerObjectIdentifier RdnAttributeType(long code) {
		if (code < 0) {
			throw new System.ArgumentException("C509 RDN attribute value out of range: " + code);
		}
		CheckUnregistered(C509AttributeType.GetOID(code) != null, "RDN attribute", code);
		return ToOID(RDN_ATTRIBUTE, code);
	}

	/*
	 * Return the stand-in for an unregistered C509 Extensions Registry value.
	 *
	 * @param code the registry value, 1 to 2^63 - 1.
	 * @throws IllegalArgumentException if the value is out of range or is registered.
	 */
	public static DerObjectIdentifier ExtensionID(long code) {
		if (code < 1) {
			throw new System.ArgumentException("C509 extension value out of range: " + code);
		}
		CheckUnregistered(C509ExtensionType.GetOID(code) != null, "extension", code);
		return ToOID(EXTENSION, code);
	}

	/*
	 * Return the stand-in for an unregistered C509 Certificate Policies Registry value.
	 *
	 * @throws IllegalArgumentException if the value is registered.
	 */
	public static DerObjectIdentifier CertificatePolicy(long code) {
		CheckUnregistered(C509ExtensionValueCodec.IsRegisteredPolicy(code), "certificate policy", code);
		return ToOID(CERTIFICATE_POLICY, code);
	}

	/*
	 * Return the stand-in for an unregistered C509 Extended Key Usages Registry value.
	 *
	 * @throws IllegalArgumentException if the value is registered.
	 */
	public static DerObjectIdentifier ExtendedKeyUsage(long code) {
		CheckUnregistered(C509ExtensionValueCodec.IsRegisteredExtendedKeyUsage(code), "extended key usage", code);
		return ToOID(EXTENDED_KEY_USAGE, code);
	}

	/*
	 * Return the stand-in for an unregistered C509 CR Attributes Registry value.
	 *
	 * @throws IllegalArgumentException if the value is registered.
	 */
	public static DerObjectIdentifier CrAttributeType(long code) {
		CheckUnregistered(C509Attribute.IsRegistered(code), "CR attribute", code);
		return ToOID(CR_ATTRIBUTE, code);
	}

	/*
	 * Return true if the object identifier is a stand-in for an unregistered code of
	 * any of the registries.
	 */
	public static bool IsUnregisteredCode(DerObjectIdentifier oid) {
		return oid.On(BCObjectIdentifiers.bc_c509);
	}

	/*
	 * Return the integer code a stand-in object identifier represents.
	 *
	 * @throws IllegalArgumentException if the object identifier is not a well-formed
	 *         stand-in.
	 */
	public static long GetCode(DerObjectIdentifier oid) {
		DerObjectIdentifier[] arcs = new DerObjectIdentifier[] { RDN_ATTRIBUTE, EXTENSION, CERTIFICATE_POLICY, EXTENDED_KEY_USAGE, CR_ATTRIBUTE };
		try {
			for (int i = 0; i != arcs.Length; i++) {
				long? code = CodeOf(arcs[i], oid);
				if (code != null) {
					return code.LongValue();
				}
			}
		}
		catch (System.IO.IOException e) {
			throw new System.ArgumentException(e.Message);
		}
		throw new System.ArgumentException("not a C509 unregistered code identifier: " + oid);
	}

	private static void CheckUnregistered(bool registered, string registry, long code) {
		if (registered) {
			throw new System.ArgumentException("C509 " + registry + " value " + code + " is registered");
		}
	}

	internal static DerObjectIdentifier ToOID(DerObjectIdentifier arc, long code) {
		if (code >= 0) {
			return arc.Branch("0").Branch(Long.ToString(code));
		}
		return arc.Branch("1").Branch(Long.ToString(-(code + 1)));
	}

	/*
	 * Return the code a stand-in in the given registry arc represents, or null if the
	 * object identifier is not in that arc.
	 *
	 * @throws IOException if the object identifier is in the arc but is not of the
	 *         form { arc 0 N } or { arc 1 N } with N at most 2^63 - 1.
	 */
	internal static long? CodeOf(DerObjectIdentifier arc, DerObjectIdentifier oid) {
		if (!oid.On(arc)) {
			return null;
		}
		string tail = oid.Id.Substring(arc.Id.Length + 1);
		int dot = tail.IndexOfOrdinal('.');
		if (dot == 1 && tail.IndexOfOrdinal('.', dot + 1) < 0) {
			char sign = tail[0];
			BigInteger magnitude = new BigInteger(tail.Substring(dot + 1));
			if ((sign == '0' || sign == '1') && magnitude.CompareTo(LONG_MAX) <= 0) {
				long value = magnitude.LongValue();
				return Longs.ValueOf(sign == '0' ? value : -value - 1);
			}
		}
		throw new System.IO.IOException("malformed C509 unregistered code identifier: " + oid);
	}

	/*
	 * In a natively signed structure a stand-in has one encoding, its int.
	 */
	internal static void CheckNotStandIn(bool nativeForm, DerObjectIdentifier oid) {
		if (nativeForm && IsUnregisteredCode(oid)) {
			throw new System.IO.IOException("C509 unregistered code identifier " + oid + " must be encoded as its int");
		}
	}
}
