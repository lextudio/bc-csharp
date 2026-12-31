namespace Org.BouncyCastle.Crypto.Signers.Xmss;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Integers = Org.BouncyCastle.Utilities.Integers;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;

/// <summary>Utils for XMSS implementation.</summary>
internal partial class XmssUtil {
	/// <summary>
	/// The floor of the logarithm base 2 of <c>n</c> - RFC 8391 sec. 3.1.1's lg() at both places
	/// WOTS+ asks for it. lg(w) is exact for a Winternitz parameter that is a power of two; lg(len1
	/// * (w - 1)) is not, but the RFC divides that one by lg(w) and floors the result, and flooring
	/// before an integer division by a positive number is the same as flooring after it.
	/// </summary>
	/// <param name="n">Number, 1 or more.</param>
	/// <returns>Logarithm to base 2 of <c>n</c>, rounded down.</returns>
	/// <remarks>
	/// Defined for <c>n</c> of 1 or more, which is all WOTS+ passes: w is the constant 16 or has
	/// been checked against 4 and 16 before it arrives, and len1 is twice a security parameter
	/// XMSSParameters resolved to a digest's own output size when it was handed nothing positive.
	/// </remarks>
	public static int Log2(int n) {
		return Integers.BitLength(n) - 1;
	}

	/// <summary>Convert int/long to n-byte array - RFC 8391 sec. 2.4's toByte(x, y).</summary>
	/// <param name="value">int/long value.</param>
	/// <param name="sizeInByte">Size of byte array in byte, at least 1.</param>
	/// <returns>int/long as big-endian byte array of size <c>sizeInByte</c>.</returns>
	/// <remarks>
	/// <c>value</c> is taken as unsigned, so a <c>sizeInByte</c> under 8 keeps its low
	/// <c>sizeInByte</c> bytes and one of 8 or more left-pads with zeros. The write is therefore
	/// the low min(<c>sizeInByte</c>, 8) bytes placed at the end of the array, which is what
	/// <see cref="Pack.LongToBigEndian_Low"/> does; that method is defined for a
	/// length of 1..8 only, hence the min.
	/// </remarks>
	public static byte[] ToBytesBigEndian(long value, int sizeInByte) {
		byte[] @out = new byte[sizeInByte];
		int len = JavaMath.Min(sizeInByte, 8);
		Pack.LongToBigEndian_Low(value, @out, sizeInByte - len, len);
		return @out;
	}

	/// <summary>
	/// Return <c>value</c> once it is confirmed to be <c>size</c> bytes long, or a freshly
	/// allocated all-zero array of that size if <c>value</c> is null.
	/// </summary>
	/// <remarks>
	/// The optional n-byte fields of the key parameter classes and of the two signature classes
	/// are all taken on these terms, and there had been a copy of the check per class - six of
	/// them, in two packages, already saying two different things about the same mistake. The
	/// wording here is the one the rest of the package uses.
	/// </remarks>
	public static byte[] ValidateOrAllocate(byte[] value, int size, string name) {
		if (value == null) {
			return new byte[size];
		}
		return ValidateSize(value, size, name);
	}

	/// <summary>The size check on its own, for a field that is required rather than optional.</summary>
	/// <param name="value">the value to check.</param>
	/// <param name="size">the size it has to be.</param>
	/// <param name="name">what to call it in a message.</param>
	/// <remarks>
	/// Absent is not a case here the way it is above: where the caller is importing a value rather
	/// than filling in a key it is building, taking the allocation for a null would substitute an
	/// all-zero value silently, so null is left to fail as the dereference it is.
	/// </remarks>
	internal static byte[] ValidateSize(byte[] value, int size, string name) {
		if (value.Length != size) {
			throw new System.ArgumentException("size of " + name + " needs to be equal to size of digest");
		}
		return value;
	}

	/// <summary>Compares two 2d-byte arrays.</summary>
	/// <param name="a">2d-byte array 1.</param>
	/// <param name="b">2d-byte array 2.</param>
	/// <returns>true if all values in 2d-byte array are equal false else.</returns>
	public static bool AreEqual(byte[][] a, byte[][] b) {
		// through org.bouncycastle.util.Arrays rather than a copy of it kept here: a byte[][] is an
		// Object[], so isNullOrContainsNull is the same walk the hasNullPointer this replaces made,
		// in the class this file already imports for the row comparison below.
		if (Arrays.IsNullOrContainsNull(a) || Arrays.IsNullOrContainsNull(b)) {
			throw new System.ArgumentNullException(null, "a or b == null");
		}
		for (int i = 0; i < a.Length; i++) {
			if (!Arrays.AreEqual(a[i], b[i])) {
				return false;
			}
		}
		return true;
	}

	/// <summary>Check whether an index is within the leaves of a tree of the given height.</summary>
	/// <param name="height">Height of binary tree.</param>
	/// <param name="index">Index to validate.</param>
	/// <returns>true if the index is below the tree's leaf count, false if it is at or above it.</returns>
	/// <remarks>
	/// <para>
	/// Only the upper bound is answered as a boolean. A negative index is not reported false but
	/// raised as an IllegalStateException, which is what a caller passing one has to be ready for -
	/// and a caller can pass one, because the index of a signature that arrived from somewhere else
	/// is read out of its encoding as a signed value. The two callers here take that inside the same
	/// catch as the false, so both come back to a verifier as a signature that did not verify.
	/// </para><para>Throws <c>IllegalStateException</c> if the index is negative.</para>
	/// </remarks>
	public static bool IsIndexValid(int height, long index) {
		if (index < 0) {
			throw new System.InvalidOperationException("index must not be negative");
		}
		return index < (1L << height);
	}

	public static long GetTreeIndex(long index, int xmssTreeHeight) {
		return index >> xmssTreeHeight;
	}

	public static int GetLeafIndex(long index, int xmssTreeHeight) {
		return (int)(index & ((1L << xmssTreeHeight) - 1L));
	}

	/// <summary>Encode a BDS state, binding its checksum to the public seed of the key it belongs to.</summary>
	/// <param name="obj">the BDS or BDSStateMap to encode.</param>
	/// <param name="publicSeed">the owning key's public seed, or null to bind nothing.</param>
	public static byte[] Serialize(object obj, byte[] publicSeed) {
		if (obj is Bds) {
			return BdsStateCodec.Encode((Bds)obj, publicSeed);
		}
		if (obj is BdsStateMap) {
			return BdsStateCodec.Encode((BdsStateMap)obj, publicSeed);
		}
		throw new System.ArgumentException("unsupported BDS state type: " + (obj != null ? obj.GetType().GetName() : "null"));
	}

	/// <summary>
	/// Decode a BDS state whose checksum was bound to nothing. Prefer
	/// deserialize(byte[], Class, byte[]) - see serialize(Object, byte[]).
	/// </summary>
	public static object Deserialize(byte[] data, System.Type clazz) {
		return Deserialize(data, clazz, null);
	}

	/// <summary>Decode a BDS state, checking its checksum against the public seed of the key it belongs to.</summary>
	/// <param name="data">the encoded state.</param>
	/// <param name="clazz">BDS or BDSStateMap.</param>
	/// <param name="publicSeed">the owning key's public seed, or null if nothing was bound.</param>
	public static object Deserialize(byte[] data, System.Type clazz, byte[] publicSeed) {
		if (clazz == typeof(Bds) || clazz == typeof(BdsStateMap)) {
			BdsStateCodec.CheckEncodingSize(data);
			if (BdsStateCodec.IsBDSStateEncoding(data)) {
				if (clazz != typeof(Bds)) {
					throw new System.IO.IOException("unexpected BDS state encoding");
				}
				return BdsStateCodec.DecodeBDS(data, publicSeed);
			}
			if (BdsStateCodec.IsBDSStateMapEncoding(data)) {
				if (clazz != typeof(BdsStateMap)) {
					throw new System.IO.IOException("unexpected BDS state map encoding");
				}
				return BdsStateCodec.DecodeBDSStateMap(data, publicSeed);
			}
		}
		throw new System.IO.IOException("the state is in the serialization of Java");
	}

	public static int CalculateTau(int index, int height) {
		int tau = 0;
		for (int i = 0; i < height; i++) {
			if (((index >> i) & 1) == 0) {
				tau = i;
				break;
			}
		}
		return tau;
	}

	public static bool IsNewBDSInitNeeded(long globalIndex, int xmssHeight, int layer) {
		if (globalIndex == 0) {
			return false;
		}
		return (globalIndex % (long)JavaMath.Pow((1 << xmssHeight), layer + 1) == 0) ? true : false;
	}

	public static bool IsNewAuthenticationPathNeeded(long globalIndex, int xmssHeight, int layer) {
		if (globalIndex == 0) {
			return false;
		}
		return ((globalIndex + 1) % (long)JavaMath.Pow((1 << xmssHeight), layer) == 0) ? true : false;
	}
}
