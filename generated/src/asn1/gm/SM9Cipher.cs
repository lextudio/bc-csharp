namespace Org.BouncyCastle.Asn1.GM;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerBitString = Org.BouncyCastle.Asn1.DerBitString;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerOctetString = Org.BouncyCastle.Asn1.DerOctetString;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/*
 * The SM9 public-key encryption ciphertext structure of GM/T 0080-2020 (the
 * C1/C2/C3 values are defined by the encryption algorithm in GM/T 0044.4).
 * <pre>
 * SM9Cipher ::= SEQUENCE {
 *     enType  INTEGER,       -- data-encapsulation type (see below)
 *     C1      BIT STRING,    -- the point C1 = [r]Q_B of G1, uncompressed (0x04||x||y)
 *     C3      OCTET STRING,  -- the MAC value C3 (32 bytes)
 *     C2      OCTET STRING   -- the encapsulated message C2
 * }
 * </pre>
 * The field order and types (enType INTEGER, C1 BIT STRING, C3/C2 OCTET STRING)
 * have been cross-checked against the GmSSL and gmsm (emmansun) reference
 * implementations of GM/T 0080-2020. The GM/T 0080-2020 data-encapsulation type
 * values are 0 = KDF stream cipher (XOR), 1 = SM4-ECB, 2 = SM4-CBC, 4 = SM4-OFB,
 * 8 = SM4-CFB, and this type represents every one of them, so that a conformant ciphertext
 * of any mode can be parsed and inspected. Which modes are <i>implemented</i> is a separate
 * question, answered one layer up: {@code Cipher.SM9} decrypts in the stream
 * ({@link #EN_TYPE_STREAM}) and SM4-ECB ({@link #EN_TYPE_SM4}) modes and refuses a ciphertext
 * whose enType is not the one it was configured for. The value is never taken as the mode to
 * decrypt in.
 * <p>
 * C1 and C3 have a fixed size, 65 and 32 bytes, and both constructors hold them to it; C2 is
 * as long as the encapsulated message makes it.
 */
public partial class Sm9Cipher : Asn1Encodable {
	/* GM/T 0080-2020 data-encapsulation type 0: the KDF-based stream cipher (XOR). */
	public const int EN_TYPE_STREAM = 0;

	/* GM/T 0080-2020 data-encapsulation type 1: SM4 in ECB mode. */
	public const int EN_TYPE_SM4 = 1;

	/* GM/T 0080-2020 data-encapsulation type 2: SM4 in CBC mode (not implemented by Cipher.SM9). */
	public const int EN_TYPE_SM4_CBC = 2;

	/* GM/T 0080-2020 data-encapsulation type 4: SM4 in OFB mode (not implemented by Cipher.SM9). */
	public const int EN_TYPE_SM4_OFB = 4;

	/* GM/T 0080-2020 data-encapsulation type 8: SM4 in CFB mode (not implemented by Cipher.SM9). */
	public const int EN_TYPE_SM4_CFB = 8;

	private readonly int enType;

	private readonly byte[] c1;

	private readonly byte[] c3;

	private readonly byte[] c2;

	public Sm9Cipher(int enType, byte[] c1, byte[] c3, byte[] c2) {
		// the same enType values getInstance takes, so that the type never writes an encoding it
		// would refuse to read back - it used to accept any int here
		if (!IsEnType(enType)) {
			throw new System.ArgumentException("unknown SM9 encryption type: " + enType);
		}
		if (c1 == null || c3 == null || c2 == null) {
			// an absent field would otherwise surface as a NullPointerException from encoding
			throw new System.ArgumentNullException(null, "SM9Cipher fields cannot be null");
		}
		CheckLengths(c1, c3);
		this.enType = enType;
		this.c1 = Arrays.Clone(c1);
		this.c3 = Arrays.Clone(c3);
		this.c2 = Arrays.Clone(c2);
	}

	private Sm9Cipher(Asn1Sequence seq) {
		int count = seq.Count;
		if (count != 4) {
			throw new System.ArgumentException("Bad sequence size: " + count);
		}
		// enType is read via hasValue rather than intValueExact so a crafted out-of-range
		// INTEGER yields a uniform IllegalArgumentException, not an ArithmeticException.
		DerInteger type = DerInteger.GetInstance(seq.GetObjectAt(0));
		int[] known = new int[] { EN_TYPE_STREAM, EN_TYPE_SM4, EN_TYPE_SM4_CBC, EN_TYPE_SM4_OFB, EN_TYPE_SM4_CFB };
		int found = -1;
		for (int i = 0; i != known.Length; i++) {
			if (type.HasValue(known[i])) {
				found = known[i];
			}
		}
		if (found < 0) {
			throw new System.ArgumentException("unknown SM9 encryption type");
		}
		this.enType = found;
		this.c1 = Octets(DerBitString.GetInstance(seq.GetObjectAt(1)));
		this.c3 = Asn1OctetString.GetInstance(seq.GetObjectAt(2)).GetOctets();
		this.c2 = Asn1OctetString.GetInstance(seq.GetObjectAt(3)).GetOctets();
		CheckLengths(c1, c3);
	}

	private static bool IsEnType(int enType) {
		return enType == EN_TYPE_STREAM || enType == EN_TYPE_SM4 || enType == EN_TYPE_SM4_CBC || enType == EN_TYPE_SM4_OFB || enType == EN_TYPE_SM4_CFB;
	}

	/*
	 * The engine reads C1 || C3 || C2 at fixed offsets, so with the sizes unchecked a C3 a byte
	 * short with C2 carrying its last byte - or a byte long carrying C2's first - decoded to
	 * different fields that concatenate to the identical input, and a C1 of any other length
	 * was taken as the point.
	 */
	private static void CheckLengths(byte[] c1, byte[] c3) {
		if (c1.Length != 65) {
			throw new System.ArgumentException("SM9 ciphertext C1 must be 65 bytes");
		}
		if (c3.Length != 32) {
			throw new System.ArgumentException("SM9 ciphertext C3 must be 32 bytes");
		}
	}

	private static byte[] Octets(DerBitString bitString) {
		if (bitString.PadBits != 0) {
			throw new System.ArgumentException("SM9 ciphertext C1 must be an octet-aligned BIT STRING");
		}
		return bitString.GetOctets();
	}

	public static Sm9Cipher GetInstance(object o) {
		if (o is Sm9Cipher) {
			return (Sm9Cipher)o;
		}
		if (o != null) {
			return new Sm9Cipher(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	public virtual int GetEnType() {
		return enType;
	}

	public virtual byte[] GetC1() {
		return Arrays.Clone(c1);
	}

	public virtual byte[] GetC3() {
		return Arrays.Clone(c3);
	}

	public virtual byte[] GetC2() {
		return Arrays.Clone(c2);
	}

	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(4);
		v.Add(new DerInteger(enType));
		v.Add(new DerBitString(c1));
		v.Add(new DerOctetString(c3));
		v.Add(new DerOctetString(c2));
		return new DerSequence(v);
	}
}
