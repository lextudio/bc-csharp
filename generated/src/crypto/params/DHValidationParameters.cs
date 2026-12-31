namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

public partial class DHValidationParameters {
	private byte[] seed;

	private int counter;

	public DHValidationParameters(byte[] seed, int counter) {
		this.seed = Arrays.Clone(seed);
		this.counter = counter;
	}

	public virtual int Counter {
		get {
			return counter;
		}
	}

	public virtual byte[] Seed {
		get {
			return Arrays.Clone(seed);
		}
	}

	public override bool Equals(object o) {
		if (!(o is DHValidationParameters)) {
			return false;
		}
		DHValidationParameters other = (DHValidationParameters)o;
		if (other.counter != this.counter) {
			return false;
		}
		return Arrays.AreEqual(this.seed, other.seed);
	}

	public override int GetHashCode() {
		return counter ^ Arrays.HashCode(seed);
	}
}
