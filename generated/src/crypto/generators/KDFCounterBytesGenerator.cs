namespace Org.BouncyCastle.Crypto.Generators;

using Org.BouncyCastle.Sharpen;
using DataLengthException = Org.BouncyCastle.Crypto.DataLengthException;
using IDerivationParameters = Org.BouncyCastle.Crypto.IDerivationParameters;
using IMac = Org.BouncyCastle.Crypto.IMac;
using IMacDerivationFunction = Org.BouncyCastle.Crypto.IMacDerivationFunction;
using Integers = Org.BouncyCastle.Utilities.Integers;
using KdfCounterParameters = Org.BouncyCastle.Crypto.Parameters.KdfCounterParameters;
using KeyParameter = Org.BouncyCastle.Crypto.Parameters.KeyParameter;

/// <summary>
/// This KDF has been defined by the publicly available NIST SP 800-108 specification.
/// NIST SP800-108 allows for alternative orderings of the input fields, meaning that the input can be formated in multiple ways.
/// There are 3 supported formats:  - Below [i]_2 is a counter of r-bits length concatenated to the fixedInputData.
/// </summary>
/// <remarks>
/// <list type="bullet">
/// <item><description>1: K(i) := PRF( KI, [i]_2 || Label || 0x00 || Context || [L]_2 ) with the counter at the very beginning of the fixedInputData (The default implementation has this format)</description></item>
/// <item><description>2: K(i) := PRF( KI, Label || 0x00 || Context || [L]_2 || [i]_2 ) with the counter at the very end of the fixedInputData</description></item>
/// <item><description>3a: K(i) := PRF( KI, Label || 0x00 || [i]_2 || Context || [L]_2 ) OR:</description></item>
/// <item><description>3b: K(i) := PRF( KI, Label || 0x00 || [i]_2 || [L]_2 || Context ) OR:</description></item>
/// <item><description>3c: K(i) := PRF( KI, Label || [i]_2 || 0x00 || Context || [L]_2 ) etc... with the counter somewhere in the 'middle' of the fixedInputData.</description></item>
/// </list>
/// This function must be called with the following KDFCounterParameters():
/// <list type="bullet">
///  <item><description>KI</description></item>
///  <item><description>The part of the fixedInputData that comes BEFORE the counter OR null</description></item>
///  <item><description>the part of the fixedInputData that comes AFTER the counter OR null </description></item>
///  <item><description>the length of the counter in bits (not bytes)</description></item>
/// </list>
/// Resulting function calls assuming an 8 bit counter.
/// <list type="bullet">
/// <item><description>1.  KDFCounterParameters(ki,     null,                                     "Label || 0x00 || Context || [L]_2]",    8);</description></item>
/// <item><description>2.  KDFCounterParameters(ki,     "Label || 0x00 || Context || [L]_2]",     null,                                    8);</description></item>
/// <item><description>3a. KDFCounterParameters(ki,     "Label || 0x00",                        "Context || [L]_2]",                    8);</description></item>
/// <item><description>3b. KDFCounterParameters(ki,     "Label || 0x00",                        "[L]_2] || Context",                    8);</description></item>
/// <item><description>3c. KDFCounterParameters(ki,     "Label",                                 "0x00 || Context || [L]_2]",            8);</description></item>
/// </list>
/// </remarks>
public partial class KdfCounterBytesGenerator : IMacDerivationFunction {
	// please refer to the standard for the meaning of the variable names
	// all field lengths are in bytes, not in bits as specified by the standard
	// fields set by the constructor
	private readonly IMac prf;

	private readonly int h;

	// fields set by init
	private byte[] fixedInputDataCtrPrefix;

	private byte[] fixedInputData_afterCtr;

	private int maxSizeExcl;

	// ios is i defined as an octet string (the binary representation)
	private byte[] ios;

	// operational
	private int generatedBytes;

	// k is used as buffer for all K(i) values
	private byte[] k;

	public KdfCounterBytesGenerator(IMac prf) {
		this.prf = prf;
		this.h = prf.GetMacSize();
		this.k = new byte[h];
	}

	public virtual void Init(IDerivationParameters param) {
		if (!(param is KdfCounterParameters)) {
			throw new System.ArgumentException("Wrong type of arguments given");
		}
		KdfCounterParameters kdfParams = (KdfCounterParameters)param;
		// --- init mac based PRF ---
		this.prf.Init(new KeyParameter(kdfParams.Ki));
		// --- set arguments ---
		this.fixedInputDataCtrPrefix = kdfParams.FixedInputDataCounterPrefix;
		this.fixedInputData_afterCtr = kdfParams.FixedInputDataCounterSuffix;
		int r = kdfParams.R;
		this.ios = new byte[r / 8];
		this.maxSizeExcl = r >= Integers.NumberOfLeadingZeros(h) ? Integer.MAX_VALUE : h << r;
		// --- set operational state ---
		generatedBytes = 0;
	}

	public virtual IMac Mac {
		get {
			return prf;
		}
	}

	public virtual int GenerateBytes(byte[] @out, int outOff, int len) {
		int generatedBytesAfter = generatedBytes + len;
		if (generatedBytesAfter < 0 || generatedBytesAfter >= maxSizeExcl) {
			throw new DataLengthException("Current KDFCTR may only be used for " + maxSizeExcl + " bytes");
		}
		if (generatedBytes % h == 0) {
			GenerateNext();
		}
		// copy what is left in the currentT (1..hash
		int toGenerate = len;
		int posInK = generatedBytes % h;
		int leftInK = h - generatedBytes % h;
		int toCopy = JavaMath.Min(leftInK, toGenerate);
		JavaSystem.Arraycopy(k, posInK, @out, outOff, toCopy);
		generatedBytes += toCopy;
		toGenerate -= toCopy;
		outOff += toCopy;
		while (toGenerate > 0) {
			GenerateNext();
			toCopy = JavaMath.Min(h, toGenerate);
			JavaSystem.Arraycopy(k, 0, @out, outOff, toCopy);
			generatedBytes += toCopy;
			toGenerate -= toCopy;
			outOff += toCopy;
		}
		return len;
	}

	private void GenerateNext() {
		int i = generatedBytes / h + 1;
		// encode i into counter buffer
		switch (ios.Length) {
		case 4:
			ios[0] = (byte)(i >>> 24);
			goto case 3;
		// fall through
		case 3:
			ios[ios.Length - 3] = (byte)(i >>> 16);
			goto case 2;
		// fall through
		case 2:
			ios[ios.Length - 2] = (byte)(i >>> 8);
			goto case 1;
		// fall through
		case 1:
			ios[ios.Length - 1] = (byte)i;
			break;
		default:
			throw new System.InvalidOperationException("Unsupported size of counter i");
		}
		// special case for K(0): K(0) is empty, so no update
		prf.BlockUpdate(fixedInputDataCtrPrefix, 0, fixedInputDataCtrPrefix.Length);
		prf.BlockUpdate(ios, 0, ios.Length);
		prf.BlockUpdate(fixedInputData_afterCtr, 0, fixedInputData_afterCtr.Length);
		prf.DoFinal(k, 0);
	}
}
