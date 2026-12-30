namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using IDerivationParameters = Org.BouncyCastle.Crypto.IDerivationParameters;

/*
 * This KDF has been defined by the publicly available NIST SP 800-108 specification.
 * NIST SP800-108 allows for alternative orderings of the input fields, meaning that the input can be formated in multiple ways.
 * There are 3 supported formats:  - Below [i]_2 is a counter of r-bits length concatenated to the fixedInputData.
 * <ul>
 * <li>1: K(i) := PRF( KI, [i]_2 || Label || 0x00 || Context || [L]_2 ) with the counter at the very beginning of the fixedInputData (The default implementation has this format)</li>
 * <li>2: K(i) := PRF( KI, Label || 0x00 || Context || [L]_2 || [i]_2 ) with the counter at the very end of the fixedInputData</li>
 * <li>3a: K(i) := PRF( KI, Label || 0x00 || [i]_2 || Context || [L]_2 ) OR:</li>
 * <li>3b: K(i) := PRF( KI, Label || 0x00 || [i]_2 || [L]_2 || Context ) OR:</li>
 * <li>3c: K(i) := PRF( KI, Label || [i]_2 || 0x00 || Context || [L]_2 ) etc... with the counter somewhere in the 'middle' of the fixedInputData.</li>
 * </ul>
 * This function must be called with the following KDFCounterParameters():
 * <ul>
 *  <li>KI</li>
 *  <li>The part of the fixedInputData that comes BEFORE the counter OR null</li>
 *  <li>the part of the fixedInputData that comes AFTER the counter OR null</li>
 *  <li>the length of the counter in bits (not bytes)</li>
 *  </ul>
 * Resulting function calls assuming an 8 bit counter.
 * <ul>
 * <li>1.  KDFCounterParameters(ki,     null,                                     "Label || 0x00 || Context || [L]_2]",    8); </li>
 * <li>2.  KDFCounterParameters(ki,     "Label || 0x00 || Context || [L]_2]",     null,                                    8); </li>
 * <li>3a. KDFCounterParameters(ki,     "Label || 0x00",                        "Context || [L]_2]",                    8);  </li>
 * <li>3b. KDFCounterParameters(ki,     "Label || 0x00",                        "[L]_2] || Context",                    8);</li>
 * <li>3c. KDFCounterParameters(ki,     "Label",                                 "0x00 || Context || [L]_2]",            8); </li>
 * </ul>
 */
public sealed partial class KdfCounterParameters : IDerivationParameters {
	private byte[] ki;

	private byte[] fixedInputDataCounterPrefix;

	private byte[] fixedInputDataCounterSuffix;

	private int r;

	/*
	 * Base constructor - suffix fixed input data only.
	 *
	 * @param ki the KDF seed
	 * @param fixedInputDataCounterSuffix  fixed input data to follow counter.
	 * @param r length of the counter in bits.
	 */
	public KdfCounterParameters(byte[] ki, byte[] fixedInputDataCounterSuffix, int r) : this(ki, null, fixedInputDataCounterSuffix, r) {
	}

	/*
	 * Base constructor - prefix and suffix fixed input data.
	 *
	 * @param ki the KDF seed
	 * @param fixedInputDataCounterPrefix fixed input data to precede counter
	 * @param fixedInputDataCounterSuffix fixed input data to follow counter.
	 * @param r length of the counter in bits.
	 */
	public KdfCounterParameters(byte[] ki, byte[] fixedInputDataCounterPrefix, byte[] fixedInputDataCounterSuffix, int r) {
		if (ki == null) {
			throw new System.ArgumentException("A KDF requires Ki (a seed) as input");
		}
		this.ki = Arrays.Clone(ki);
		if (fixedInputDataCounterPrefix == null) {
			this.fixedInputDataCounterPrefix = new byte[0];
		}
		else {
			this.fixedInputDataCounterPrefix = Arrays.Clone(fixedInputDataCounterPrefix);
		}
		if (fixedInputDataCounterSuffix == null) {
			this.fixedInputDataCounterSuffix = new byte[0];
		}
		else {
			this.fixedInputDataCounterSuffix = Arrays.Clone(fixedInputDataCounterSuffix);
		}
		if (r != 8 && r != 16 && r != 24 && r != 32) {
			throw new System.ArgumentException("Length of counter should be 8, 16, 24 or 32");
		}
		this.r = r;
	}

	public byte[] Ki {
		get {
			return ki;
		}
	}

	public byte[] FixedInputData {
		get {
			//Retained for backwards compatibility
			return Arrays.Clone(fixedInputDataCounterSuffix);
		}
	}

	public byte[] FixedInputDataCounterPrefix {
		get {
			return Arrays.Clone(fixedInputDataCounterPrefix);
		}
	}

	public byte[] FixedInputDataCounterSuffix {
		get {
			return Arrays.Clone(fixedInputDataCounterSuffix);
		}
	}

	public int R {
		get {
			return r;
		}
	}
}
