namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

public partial class DsaValidationParameters {
	private int usageIndex;

	private byte[] seed;

	private int counter;

	public DsaValidationParameters(byte[] seed, int counter) : this(seed, counter, -1) {
	}

	public DsaValidationParameters(byte[] seed, int counter, int usageIndex) {
		this.seed = Arrays.Clone(seed);
		this.counter = counter;
		this.usageIndex = usageIndex;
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

	public virtual int UsageIndex {
		get {
			return usageIndex;
		}
	}

	public override int GetHashCode() {
		return counter ^ Arrays.HashCode(seed);
	}

	public override bool Equals(object o) {
		if (!(o is DsaValidationParameters)) {
			return false;
		}
		DsaValidationParameters other = (DsaValidationParameters)o;
		if (other.counter != this.counter) {
			return false;
		}
		return Arrays.AreEqual(this.seed, other.seed);
	}
}
