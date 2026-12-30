namespace Org.BouncyCastle.Asn1.GM;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerBitString = Org.BouncyCastle.Asn1.DerBitString;
using DerOctetString = Org.BouncyCastle.Asn1.DerOctetString;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/*
 * The SM9 signature data structure of GM/T 0080-2020 (the (h, S) values are
 * defined by the signature algorithm in GM/T 0044.2).
 * <pre>
 * SM9Signature ::= SEQUENCE {
 *     h  OCTET STRING,   -- the integer h, 32 bytes big-endian
 *     S  BIT STRING      -- the point S of G1, uncompressed (0x04 || x || y)
 * }
 * </pre>
 * The h OCTET STRING / S BIT STRING encoding has been cross-checked against the
 * GmSSL and gmsm (emmansun) reference implementations of GM/T 0080-2020. This is
 * the structure the JCA {@code SM9} signature produces and consumes; the
 * lightweight {@link org.bouncycastle.crypto.signers.SM9Signer} works with the raw
 * h || S components, which this type wraps.
 * <p>
 * Both components have a fixed size, h 32 bytes and S 65, and both constructors hold them
 * to it.
 */
public partial class Sm9Signature : Asn1Encodable {
	private readonly byte[] h;

	private readonly byte[] s;

	public Sm9Signature(byte[] h, byte[] s) {
		if (h == null || s == null) {
			// an absent component would otherwise surface as a NullPointerException from encoding
			throw new System.ArgumentNullException(null, "SM9Signature fields cannot be null");
		}
		CheckLengths(h, s);
		this.h = Arrays.Clone(h);
		this.s = Arrays.Clone(s);
	}

	private Sm9Signature(Asn1Sequence seq) {
		int count = seq.Count;
		if (count != 2) {
			throw new System.ArgumentException("Bad sequence size: " + count);
		}
		this.h = Asn1OctetString.GetInstance(seq.GetObjectAt(0)).GetOctets();
		this.s = Octets(DerBitString.GetInstance(seq.GetObjectAt(1)));
		CheckLengths(h, s);
	}

	/*
	 * The signer reads h || S at fixed offsets, so with the sizes unchecked two encodings that
	 * divide the same 97 bytes differently between the fields - an h of 31 bytes and an S of 66,
	 * say - decoded to different components that concatenate to the identical h || S, and one
	 * signature had several encodings.
	 */
	private static void CheckLengths(byte[] h, byte[] s) {
		if (h.Length != 32) {
			throw new System.ArgumentException("SM9 signature h must be 32 bytes");
		}
		if (s.Length != 65) {
			throw new System.ArgumentException("SM9 signature S must be 65 bytes");
		}
	}

	private static byte[] Octets(DerBitString bitString) {
		if (bitString.PadBits != 0) {
			throw new System.ArgumentException("SM9 signature S must be an octet-aligned BIT STRING");
		}
		return bitString.GetOctets();
	}

	public static Sm9Signature GetInstance(object o) {
		if (o is Sm9Signature) {
			return (Sm9Signature)o;
		}
		if (o != null) {
			return new Sm9Signature(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	public virtual byte[] GetH() {
		return Arrays.Clone(h);
	}

	public virtual byte[] GetS() {
		return Arrays.Clone(s);
	}

	public override Asn1Object ToAsn1Object() {
		return new DerSequence(new DerOctetString(h), new DerBitString(s));
	}
}
