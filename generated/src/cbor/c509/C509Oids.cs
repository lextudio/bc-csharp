namespace Org.BouncyCastle.Cbor.C509;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using Exceptions = Org.BouncyCastle.Utilities.Exceptions;

/// <summary>
/// Conversion between <see cref="DerObjectIdentifier"/> and the unwrapped CBOR OID form of
/// RFC 9090, which is the byte string holding the content octets of the DER encoding
/// of the object identifier.
/// </summary>
internal partial class C509Oids {
	/// <summary>Return the DER content octets of the given object identifier.</summary>
	internal static byte[] ToContents(DerObjectIdentifier oid) {
		byte[] der;
		try {
			der = oid.GetEncoded();
		}
		catch (System.IO.IOException e) {
			// an ASN1ObjectIdentifier always has an encoding
			throw Exceptions.IllegalStateException("unable to encode OID: " + e.Message, e);
		}
		// strip the identifier and length octets
		int lengthOctets = 1;
		int len = der[1] & 0xFF;
		if (len > 0x80) {
			lengthOctets += len - 0x80;
		}
		return Arrays.CopyOfRange(der, 1 + lengthOctets, der.Length);
	}

	/// <summary>Reconstruct an object identifier from DER content octets.</summary>
	/// <remarks>Throws <c>IOException</c> if the content octets are not a valid OID encoding.</remarks>
	internal static DerObjectIdentifier FromContents(byte[] contents) {
		if (contents.Length < 1) {
			throw new System.IO.IOException("CBOR OID content is empty");
		}
		try {
			return DerObjectIdentifier.FromContents(contents);
		}
		catch (System.Exception e) when (Org.BouncyCastle.Sharpen.Throwables.IsRuntime(e)) {
			throw Exceptions.IoException("malformed CBOR OID content", e);
		}
	}

	private C509Oids() {
	}
}
