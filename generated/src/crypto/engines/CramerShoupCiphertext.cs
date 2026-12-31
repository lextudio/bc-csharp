namespace Org.BouncyCastle.Crypto.Engines;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;

/// <summary>Class, holding Cramer Shoup ciphertexts (u1, u2, e, v)</summary>
public partial class CramerShoupCiphertext {
	internal BigInteger u1;

	internal BigInteger u2;

	internal BigInteger e;

	internal BigInteger v;

	public CramerShoupCiphertext() {
	}

	public CramerShoupCiphertext(BigInteger u1, BigInteger u2, BigInteger e, BigInteger v) {
		this.u1 = u1;
		this.u2 = u2;
		this.e = e;
		this.v = v;
	}

	public CramerShoupCiphertext(byte[] c) {
		int off = 0;
		int s;
		byte[] tmp;
		s = Pack.BigEndianToInt(c, off);
		off += 4;
		tmp = Arrays.CopyOfRange(c, off, off + s);
		off += s;
		u1 = new BigInteger(tmp);
		s = Pack.BigEndianToInt(c, off);
		off += 4;
		tmp = Arrays.CopyOfRange(c, off, off + s);
		off += s;
		u2 = new BigInteger(tmp);
		s = Pack.BigEndianToInt(c, off);
		off += 4;
		tmp = Arrays.CopyOfRange(c, off, off + s);
		off += s;
		e = new BigInteger(tmp);
		s = Pack.BigEndianToInt(c, off);
		off += 4;
		tmp = Arrays.CopyOfRange(c, off, off + s);
		off += s;
		v = new BigInteger(tmp);
	}

	public virtual BigInteger U1 {
		get {
			return u1;
		}
		set {
			this.u1 = value;
		}
	}

	public virtual BigInteger U2 {
		get {
			return u2;
		}
		set {
			this.u2 = value;
		}
	}

	public virtual BigInteger E {
		get {
			return e;
		}
		set {
			this.e = value;
		}
	}

	public virtual BigInteger V {
		get {
			return v;
		}
		set {
			this.v = value;
		}
	}

	public override string ToString() {
		StringBuilder result = new StringBuilder();
		result.Append("u1: " + u1.ToString());
		result.Append("\nu2: " + u2.ToString());
		result.Append("\ne: " + e.ToString());
		result.Append("\nv: " + v.ToString());
		return result.ToString();
	}

	/// <summary>
	/// convert the cipher-text in a byte array,
	/// prepending them with 4 Bytes for their length
	/// </summary>
	/// <returns>a byte array of the cipher text.</returns>
	public virtual byte[] ToByteArray() {
		byte[] u1Bytes = u1.ToByteArray();
		int u1Length = u1Bytes.Length;
		byte[] u2Bytes = u2.ToByteArray();
		int u2Length = u2Bytes.Length;
		byte[] eBytes = e.ToByteArray();
		int eLength = eBytes.Length;
		byte[] vBytes = v.ToByteArray();
		int vLength = vBytes.Length;
		int off = 0;
		byte[] result = new byte[u1Length + u2Length + eLength + vLength + 4 * 4];
		Pack.IntToBigEndian(u1Length, result, off);
		off += 4;
		JavaSystem.Arraycopy(u1Bytes, 0, result, off, u1Length);
		off += u1Length;
		Pack.IntToBigEndian(u2Length, result, off);
		off += 4;
		JavaSystem.Arraycopy(u2Bytes, 0, result, off, u2Length);
		off += u2Length;
		Pack.IntToBigEndian(eLength, result, off);
		off += 4;
		JavaSystem.Arraycopy(eBytes, 0, result, off, eLength);
		off += eLength;
		Pack.IntToBigEndian(vLength, result, off);
		off += 4;
		JavaSystem.Arraycopy(vBytes, 0, result, off, vLength);
		off += vLength;
		return result;
	}
}
