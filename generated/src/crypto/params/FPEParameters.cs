namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using RadixConverter = Org.BouncyCastle.Crypto.Utilities.RadixConverter;

public sealed partial class FpeParameters : ICipherParameters {
	private readonly KeyParameter key;

	private readonly RadixConverter radixConverter;

	private readonly byte[] tweak;

	private readonly bool useInverse;

	public FpeParameters(KeyParameter key, int radix, byte[] tweak) : this(key, radix, tweak, false) {
	}

	public FpeParameters(KeyParameter key, int radix, byte[] tweak, bool useInverse) : this(key, new RadixConverter(radix), tweak, useInverse) {
	}

	public FpeParameters(KeyParameter key, RadixConverter radixConverter, byte[] tweak, bool useInverse) {
		this.key = key;
		this.radixConverter = radixConverter;
		this.tweak = Arrays.Clone(tweak);
		this.useInverse = useInverse;
	}

	public KeyParameter Key {
		get {
			return key;
		}
	}

	public int Radix {
		get {
			return radixConverter.Radix;
		}
	}

	public RadixConverter RadixConverter {
		get {
			return radixConverter;
		}
	}

	public byte[] Tweak {
		get {
			return Arrays.Clone(tweak);
		}
	}

	public bool IsUsingInverseFunction {
		get {
			return useInverse;
		}
	}
}
