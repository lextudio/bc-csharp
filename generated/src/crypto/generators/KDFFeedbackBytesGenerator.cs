namespace Org.BouncyCastle.Crypto.Generators;

using Org.BouncyCastle.Sharpen;
using DataLengthException = Org.BouncyCastle.Crypto.DataLengthException;
using IDerivationParameters = Org.BouncyCastle.Crypto.IDerivationParameters;
using IMac = Org.BouncyCastle.Crypto.IMac;
using IMacDerivationFunction = Org.BouncyCastle.Crypto.IMacDerivationFunction;
using Integers = Org.BouncyCastle.Utilities.Integers;
using KdfFeedbackParameters = Org.BouncyCastle.Crypto.Parameters.KdfFeedbackParameters;
using KeyParameter = Org.BouncyCastle.Crypto.Parameters.KeyParameter;

/// <summary>This KDF has been defined by the publicly available NIST SP 800-108 specification.</summary>
public partial class KdfFeedbackBytesGenerator : IMacDerivationFunction {
	// please refer to the standard for the meaning of the variable names
	// all field lengths are in bytes, not in bits as specified by the standard
	// fields set by the constructor
	private readonly IMac prf;

	private readonly int h;

	// fields set by init
	private byte[] fixedInputData;

	private int maxSizeExcl;

	// ios is i defined as an octet string (the binary representation)
	private byte[] ios;

	private byte[] iv;

	private bool useCounter;

	// operational
	private int generatedBytes;

	// k is used as buffer for all K(i) values
	private byte[] k;

	public KdfFeedbackBytesGenerator(IMac prf) {
		this.prf = prf;
		this.h = prf.GetMacSize();
		this.k = new byte[h];
	}

	public virtual void Init(IDerivationParameters @params) {
		if (!(@params is KdfFeedbackParameters)) {
			throw new System.ArgumentException("Wrong type of arguments given");
		}
		KdfFeedbackParameters feedbackParams = (KdfFeedbackParameters)@params;
		// --- init mac based PRF ---
		this.prf.Init(new KeyParameter(feedbackParams.Ki));
		// --- set arguments ---
		this.fixedInputData = feedbackParams.FixedInputData;
		int r = feedbackParams.R;
		this.ios = new byte[r / 8];
		if (feedbackParams.UseCounter) {
			// this is more conservative than the spec
			this.maxSizeExcl = r >= Integers.NumberOfLeadingZeros(h) ? Integer.MAX_VALUE : h << r;
		}
		else {
			this.maxSizeExcl = Integer.MAX_VALUE;
		}
		this.iv = feedbackParams.Iv;
		this.useCounter = feedbackParams.UseCounter;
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
		// TODO enable IV
		if (generatedBytes == 0) {
			prf.BlockUpdate(iv, 0, iv.Length);
		}
		else {
			prf.BlockUpdate(k, 0, k.Length);
		}
		if (useCounter) {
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
			prf.BlockUpdate(ios, 0, ios.Length);
		}
		prf.BlockUpdate(fixedInputData, 0, fixedInputData.Length);
		prf.DoFinal(k, 0);
	}
}
