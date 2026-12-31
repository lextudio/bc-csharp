namespace Org.BouncyCastle.Crypto.Generators;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;
using ConstraintUtils = Org.BouncyCastle.Crypto.Constraints.ConstraintUtils;
using DHParameters = Org.BouncyCastle.Crypto.Parameters.DHParameters;
using Properties = Org.BouncyCastle.Utilities.Properties;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;
using WNafUtilities = Org.BouncyCastle.Math.EC.Multiplier.WNafUtilities;

internal partial class DHKeyGeneratorHelper {
	internal static readonly DHKeyGeneratorHelper INSTANCE = new DHKeyGeneratorHelper();

	private static readonly BigInteger ONE = BigInteger.ValueOf(1);

	private static readonly BigInteger TWO = BigInteger.ValueOf(2);

	private DHKeyGeneratorHelper() {
	}

	/// <summary>
	/// Refuse a private value length l below twice the security strength of p (SP 800-56A Rev3 sec. 5.6.1.1's 2s
	/// floor), unless <see cref="Properties.DHAllowShortPrivateValue"/> is set. l may come with parameters chosen by
	/// someone else, and an l-bit private value can be recovered with about 2^(l/2) work. See
	/// <c>securityStrengthFor(BigInteger)</c> for the strength used.
	/// </summary>
	internal static void CheckPrivateValueLength(BigInteger p, int l) {
		if (l != 0) {
			int minL = 2 * SecurityStrengthFor(p);
			if (l < minL && !Properties.IsOverrideSet(Properties.DHAllowShortPrivateValue)) {
				throw new System.ArgumentException("when l value specified, it must not be less than " + minL + " for a " + p.BitLength() + " bit p");
			}
		}
	}

	/// <summary>
	/// The security strength s of p, in bits. From 4096 bits up this follows the strengths SP 800-56A Rev3 Appendix D
	/// assigns the safe-prime groups (152, 176 and 200 bits for 4096, 6144 and 8192-bit p, the values DHStandardGroups
	/// uses for l), applied as steps to any p of at least that size, which is BC's extension of the table; otherwise,
	/// and where it is higher, the SP 800-57 strength.
	/// </summary>
	internal static int SecurityStrengthFor(BigInteger p) {
		int pBits = p.BitLength();
		int s = ConstraintUtils.BitsOfSecurityFor(p);
		int appendixD = (pBits >= 8192) ? 200 : (pBits >= 6144) ? 176 : (pBits >= 4096) ? 152 : 0;
		return JavaMath.Max(s, appendixD);
	}

	internal virtual BigInteger CalculatePrivate(DHParameters dhParams, SecureRandom random) {
		int limit = dhParams.L;
		if (limit != 0) {
			int minWeight = limit >>> 2;
			/*
			 * PKCS#3 sec. 7.1: when l is given, x is an l-bit integer, 2^(l-1) <= x < 2^l. At l == bitLength(p) that
			 * can be at or above p - 1, which is harmless: only x mod ord(g) matters, and the values reducing below
			 * 2^(l-1) are disjoint from those that do not, so a single draw still carries l - 1 bits.
			 */
			for (; ; ) {
				BigInteger x = BigIntegers.CreateRandomBigInteger(limit, random).SetBit(limit - 1);
				if (WNafUtilities.GetNafWeight(x) >= minWeight) {
					return x;
				}
			}
		}
		BigInteger min = TWO;
		int m = dhParams.M;
		if (m != 0) {
			min = ONE.ShiftLeft(m - 1);
		}
		BigInteger q = dhParams.Q;
		if (q == null) {
			q = dhParams.P;
		}
		BigInteger max = q.Subtract(TWO);
		int minWeight_1 = max.BitLength() >>> 2;
		for (; ; ) {
			BigInteger x = BigIntegers.CreateRandomInRange(min, max, random);
			if (WNafUtilities.GetNafWeight(x) >= minWeight_1) {
				return x;
			}
		}
	}

	/// <summary>
	/// Generate a private value x and public value y, redrawing x while y falls outside [2, p - 2] (an x that is a
	/// multiple of ord(g), or ord(g)/2). The redraw is skipped for a g itself outside [2, p - 2], where no x helps.
	/// </summary>
	/// <returns>{x, y}</returns>
	internal virtual BigInteger[] CalculateKeyPair(DHParameters dhParams, SecureRandom random) {
		BigInteger p = dhParams.P;
		BigInteger pSub2 = p.Subtract(TWO);
		bool checkY = IsInRange(dhParams.G, pSub2);
		for (; ; ) {
			BigInteger x = CalculatePrivate(dhParams, random);
			BigInteger y = CalculatePublic(dhParams, x);
			if (!checkY || IsInRange(y, pSub2)) {
				return new BigInteger[] { x, y };
			}
		}
	}

	private static bool IsInRange(BigInteger v, BigInteger pSub2) {
		return v.CompareTo(TWO) >= 0 && v.CompareTo(pSub2) <= 0;
	}

	internal virtual BigInteger CalculatePublic(DHParameters dhParams, BigInteger x) {
		return dhParams.G.ModPow(x, dhParams.P);
	}
}
