namespace Org.BouncyCastle.Crypto.Signers;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

public partial class RandomDsaKCalculator : IDsaKCalculator {
	private static readonly BigInteger ZERO = BigInteger.ValueOf(0);

	private BigInteger q;

	private SecureRandom random;

	public virtual bool IsDeterministic {
		get {
			return false;
		}
	}

	public virtual void Init(BigInteger n, SecureRandom random) {
		this.q = n;
		this.random = random;
	}

	public virtual void Init(BigInteger n, BigInteger d, byte[] message) {
		throw new System.InvalidOperationException("Operation not supported");
	}

	public virtual BigInteger NextK() {
		int qBitLength = q.BitLength();
		BigInteger k;
		do {
			k = BigIntegers.CreateRandomBigInteger(qBitLength, random);
		} while (k.Equals(ZERO) || k.CompareTo(q) >= 0);
		return k;
	}
}
