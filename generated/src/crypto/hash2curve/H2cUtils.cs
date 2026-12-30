namespace Org.BouncyCastle.Crypto.Hash2curve;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using ECCurve = Org.BouncyCastle.Math.EC.ECCurve;

/*
 * Utility functions for hash 2 curve
 * <p>
 * This implementation follows the straight-line, branch-free algorithmic structure required by RFC
 * 9380, ensuring that all code paths perform the same sequence of mathematical operations
 * regardless of input values. However, it relies on Java's BigInteger arithmetic and standard JVM
 * execution characteristics, neither of which provides strict guarantees of constant-time behavior
 * at the microarchitectural level. Operations such as modular exponentiation, multiplication,
 * inversion, and even conditional value selection (cmov) may execute in variable time depending on
 * internal optimizations, operand size, and JIT behavior.
 * <p>
 * For most applications, this is sufficient to avoid the major side-channel pitfalls associated
 * with probabilistic or data-dependent loops (e.g., try-and-increment). But if your threat model
 * requires strong, formally constant-time guarantees, such as protection against local timing
 * attacks or hostile co-tenant environments, you should consider using a lower-level language with
 * fixed-limb field arithmetic and verifiable constant-time primitives. Java cannot practically
 * provide such guarantees with BigInteger-based implementations.
 */
public partial class H2cUtils {
	/*
	 * Constant time implementation of selection of value based on condition
	 *
	 * @param a value selected on condition = false
	 * @param b value selected on condition = true
	 * @param condition condition
	 * @return 'a' if condition is false, else 'b'
	 */
	public static BigInteger Cmov(BigInteger a, BigInteger b, bool condition) {
		return condition ? b : a;
	}

	/*
	 * Test if a value is square in a prime field order
	 *
	 * @param val value to test
	 * @param order prime field order
	 * @return true if val is square
	 */
	public static bool IsSquare(BigInteger val, BigInteger order) {
		BigInteger modPow = val.ModPow(order.Subtract(BigInteger.ONE).Divide(BigInteger.ValueOf(2)), order);
		return modPow.Equals(BigInteger.ONE) || modPow.Equals(BigInteger.ZERO);
	}

	/*
	 * Calculate the square root of val in a prime field order
	 *
	 * @param val value
	 * @param order prime field order
	 * @return square root of val in field order
	 */
	public static BigInteger Sqrt(BigInteger val, BigInteger order) {
		// Get the largest integer c1 where 2^c1 divides order - 1
		int c1 = order.Subtract(BigInteger.ONE).GetLowestSetBit();
		BigInteger c2 = order.Subtract(BigInteger.ONE).Divide(BigInteger.ValueOf(2).Pow(c1));
		BigInteger c3 = c2.Subtract(BigInteger.ONE).Divide(BigInteger.ValueOf(2));
		BigInteger c4 = GetFirstNonSquare(order);
		BigInteger c5 = c4.ModPow(c2, order);
		// Procedure
		BigInteger z = val.ModPow(c3, order);
		BigInteger t = (z.Multiply(z).Multiply(val)).Mod(order);
		z = (z.Multiply(val)).Mod(order);
		BigInteger b = t;
		BigInteger c = c5;
		for (int i = c1; i >= 2; i--) {
			for (int j = 1; j <= i - 2; j++) {
				b = (b.Multiply(b)).Mod(order);
			}
			bool e = b.Equals(BigInteger.ONE);
			BigInteger zt = (z.Multiply(c)).Mod(order);
			z = Cmov(zt, z, e);
			c = (c.Multiply(c)).Mod(order);
			BigInteger tt = (t.Multiply(c)).Mod(order);
			t = Cmov(tt, t, e);
			b = t;
		}
		return z;
	}

	/*
	 * Returns the sign of the BigInteger 'val' using the given ECCurve 'curve'.
	 *
	 * @param val the BigInteger value
	 * @param curve the EC curve specifying the curve field
	 * @return the sign of 'val'
	 * @throws IllegalArgumentException if curve.getField().getDimension() != 1
	 */
	public static int Sgn0(BigInteger val, ECCurve curve) {
		if (curve.Field.Dimension == 1) {
			return val.IntValue() & 1;
		}
		throw new System.ArgumentException("Extension fields must be 1 for supported elliptic curves");
	}

	/*
	 * Calculates the modular inverse of a BigInteger 'val' with respect to a given BigInteger 'order'.
	 *
	 * @param val the BigInteger value to calculate the inverse for
	 * @param order the BigInteger representing the order
	 * @return the modular inverse of 'val' with respect to 'order'
	 */
	public static BigInteger Inv0(BigInteger val, BigInteger order) {
		return val.ModInverse(order);
	}

	/*
	 * Convert an integer value to a byte array of a specified length.
	 *
	 * @param val the integer value to be converted
	 * @param len the length of the resulting byte array
	 * @return the byte array representation of the integer value
	 * @throws IllegalArgumentException if the value requires more bytes than the assigned length size
	 */
	public static byte[] I2osp(int val, int len) {
		byte[] lengthVal = (new BigInteger(Strings.ValueOf(val))).ToByteArray();
		byte[] paddedLengthVal = ((byte[])lengthVal.Clone());
		if (paddedLengthVal.Length > 1 && paddedLengthVal[0] == 0x00) {
			// Remove leading 00
			paddedLengthVal = Arrays.CopyOfRange(paddedLengthVal, 1, paddedLengthVal.Length);
		}
		if (paddedLengthVal.Length > len) {
			throw new System.ArgumentException("Value require more bytes than the assigned length size");
		}
		if (paddedLengthVal.Length < len) {
			// Pad up to expected size
			for (int i = paddedLengthVal.Length; i < len; i++) {
				paddedLengthVal = Arrays.Concatenate(new byte[] { 0x00 }, paddedLengthVal);
			}
		}
		return paddedLengthVal;
	}

	/*
	 * Converts a byte array to a BigInteger.
	 *
	 * @param val the byte array to convert
	 * @return the BigInteger representation of the byte array
	 */
	public static BigInteger Os2ip(byte[] val) {
		// Make sure we get a positive value by adding 0x00 as leading byte in the value byte array
		return new BigInteger(Arrays.Concatenate(new byte[] { 0x00 }, val));
	}

	/*
	 * Performs bitwise XOR operation on two byte arrays.
	 *
	 * @param arg1 the first byte array
	 * @param arg2 the second byte array
	 * @return the result of the XOR operation as a new byte array
	 * @throws NullPointerException if either arg1 or arg2 is null
	 * @throws IllegalArgumentException if arg1 and arg2 have different lengths
	 */
	public static byte[] Xor(byte[] arg1, byte[] arg2) {
		RequireNonNull(arg1, "XOR argument must not be null");
		RequireNonNull(arg2, "XOR argument must not be null");
		if (arg1.Length != arg2.Length) {
			throw new System.ArgumentException("XOR operation on parameters of different lengths");
		}
		byte[] xorArray = new byte[arg1.Length];
		for (int i = 0; i < arg1.Length; i++) {
			xorArray[i] = (byte)((sbyte)arg1[i] ^ (sbyte)arg2[i]);
		}
		return xorArray;
	}

	/*
	 * Get the first non-square member of the curve order
	 *
	 * @param order curve order
	 * @return first non-square member of the curve order
	 */
	private static BigInteger GetFirstNonSquare(BigInteger order) {
		BigInteger maxCount = new BigInteger("1000");
		BigInteger nonSquare = BigInteger.ONE;
		while (IsSquare(nonSquare, order)) {
			nonSquare = nonSquare.Add(BigInteger.ONE);
			if (nonSquare.CompareTo(maxCount) > 0) {
				throw new Org.BouncyCastle.Sharpen.RuntimeException("Illegal Field. No non square value can be found");
			}
		}
		return nonSquare;
	}

	private static void RequireNonNull(object o, string msg) {
		if (o == null) {
			throw new System.ArgumentNullException(null, msg);
		}
	}
}
