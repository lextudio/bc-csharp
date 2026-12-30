namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;

public partial class RC5Parameters : KeyParameter {
	private int rounds;

	public RC5Parameters(byte[] key, int rounds) : base(key.Length > 255 ? TooLong() : key) {
		this.rounds = rounds;
	}

	private static byte[] TooLong() {
		throw new System.ArgumentException("RC5 key length can be no greater than 255");
	}

	public virtual int Rounds {
		get {
			return rounds;
		}
	}
}
