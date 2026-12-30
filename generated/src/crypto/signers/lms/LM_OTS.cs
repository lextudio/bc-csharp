namespace Org.BouncyCastle.Crypto.Signers.Lms;

using Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using IDigest = Org.BouncyCastle.Crypto.IDigest;
using LMOtsParameters = Org.BouncyCastle.Crypto.Parameters.LMOtsParameters;
using LMSigParameters = Org.BouncyCastle.Crypto.Parameters.LMSigParameters;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;

internal partial class LM_Ots {
	private const short D_PBLC = unchecked((short)(0x8080));

	private const int ITER_K = 20;

	private const int ITER_PREV = 23;

	private const int ITER_J = 22;

	internal const int SEED_RANDOMISER_INDEX = ~2;

	internal const short D_MESG = unchecked((short)(0x8181));

	public static int Coef(byte[] S, int i, int w) {
		int index = (i * w) / 8;
		int digits_per_byte = 8 / w;
		int shift = w * (~i & (digits_per_byte - 1));
		int mask = (1 << w) - 1;
		return ((sbyte)S[index] >>> shift) & mask;
	}

	internal static int Cksm(byte[] S, int sLen, LMOtsParameters parameters) {
		int sum = 0;
		int w = parameters.GetW();
		// NB assumption about size of "w" not overflowing integer.
		int maxDigit = (1 << w) - 1;
		int digitCount = sLen * 8 / w;
		for (int i = 0; i < digitCount; i++) {
			sum = sum + maxDigit - Coef(S, i, w);
		}
		return sum << parameters.GetLs();
	}

	/*
	 * Append the checksum of the first n bytes of Q to them, as the two bytes the chains after the
	 * message digest carry (RFC 8554 sec. 4.5).
	 */
	private static void AppendCksm(byte[] Q, int n, LMOtsParameters parameters) {
		int cs = Cksm(Q, n, parameters);
		Pack.ShortToBigEndian((short)cs, Q, n);
	}

	public static byte[] Lms_ots_generatePublicKey(LMOtsParameters parameter, byte[] I, int q, byte[] masterSecret) {
		//
		// Start hash that computes the final value.
		//
		int p = parameter.GetP();
		int n = parameter.GetN();
		int maxDigit = (1 << parameter.GetW()) - 1;
		IDigest publicKeyDigest = DigestUtil.GetDigest(parameter);
		byte[] prehashPrefix = Composer.Compose().Bytes(I).U32str(q).U16str(D_PBLC).PadUntil(0, 22).Build();
		publicKeyDigest.BlockUpdate(prehashPrefix, 0, prehashPrefix.Length);
		IDigest chainDigest = DigestUtil.GetDigest(parameter);
		byte[] buf = Composer.Compose().Bytes(I).U32str(q).PadUntil(0, 23 + chainDigest.GetDigestSize()).Build();
		SeedDerive derive = new SeedDerive(I, masterSecret, DigestUtil.GetDigest(parameter));
		derive.SetQ(q);
		derive.SetJ(0);
		for (int i = 0; i < p; i++) {
			derive.DeriveSeed(buf, i < p - 1, ITER_PREV);
			// Private Key!
			Pack.ShortToBigEndian((short)i, buf, ITER_K);
			for (int j = 0; j < maxDigit; j++) {
				buf[ITER_J] = (byte)j;
				chainDigest.BlockUpdate(buf, 0, buf.Length);
				chainDigest.DoFinal(buf, ITER_PREV);
			}
			publicKeyDigest.BlockUpdate(buf, ITER_PREV, n);
		}
		byte[] K = new byte[publicKeyDigest.GetDigestSize()];
		publicKeyDigest.DoFinal(K, 0);
		return K;
	}

	// TODO[lms] Remove as unused?
	public static LMOtsSignature Lm_ots_generate_signature(LMSigParameters sigParams, LMOtsPrivateKey privateKey, byte[][] path, byte[] message, bool preHashed) {
		// The randomizer C is an input to Q and is carried in the signature for the verifier to reuse, so a
		// caller supplying Q must supply the C it hashed into it; there is no parameter here to receive it.
		if (preHashed) {
			throw new System.ArgumentException("pre-hashed signing must use LMOtsGenerateSignature");
		}
		//
		// Add the randomizer.
		//
		LmsContext qCtx = privateKey.GetSignatureContext(sigParams, path);
		LmsUtils.ByteArray(message, 0, message.Length, qCtx);
		return Lm_ots_generate_signature(privateKey, qCtx.CollectQ(privateKey.GetParameter()), qCtx.GetC());
	}

	public static LMOtsSignature Lm_ots_generate_signature(LMOtsPrivateKey privateKey, byte[] Q, byte[] C) {
		LMOtsParameters parameter = privateKey.GetParameter();
		int n = parameter.GetN();
		int p = parameter.GetP();
		int w = parameter.GetW();
		byte[] sigComposer = new byte[p * n];
		IDigest ctx = DigestUtil.GetDigest(parameter);
		SeedDerive derive = privateKey.GetDerivationFunction();
		AppendCksm(Q, n, parameter);
		byte[] tmp = Composer.Compose().Bytes(privateKey.GetI()).U32str(privateKey.GetQ()).PadUntil(0, ITER_PREV + n).Build();
		derive.SetJ(0);
		for (int i = 0; i < p; i++) {
			Pack.ShortToBigEndian((short)i, tmp, ITER_K);
			derive.DeriveSeed(tmp, i < p - 1, ITER_PREV);
			int a = Coef(Q, i, w);
			for (int j = 0; j < a; j++) {
				tmp[ITER_J] = (byte)j;
				ctx.BlockUpdate(tmp, 0, ITER_PREV + n);
				ctx.DoFinal(tmp, ITER_PREV);
			}
			JavaSystem.Arraycopy(tmp, ITER_PREV, sigComposer, n * i, n);
		}
		return new LMOtsSignature(parameter, C, sigComposer);
	}

	// TODO[lms] Remove as unused (and convert tests)?
	public static bool Lm_ots_validate_signature(LMOtsPublicKey publicKey, LMOtsSignature signature, byte[] message, bool prehashed) {
		// This entry point always hashes the message itself; a caller holding Q needs the context-based
		// LMOtsValidateSignatureCalculate overload.
		if (prehashed) {
			throw new System.ArgumentException("pre-hashed verification must use an LMSContext");
		}
		if (!signature.GetType().Equals(publicKey.GetParameter())) {
			throw new LmsException("public key and signature ots types do not match");
		}
		return Arrays.AreEqual(Lm_ots_validate_signature_calculate(publicKey, signature, message), publicKey.GetK());
	}

	public static byte[] Lm_ots_validate_signature_calculate(LMOtsPublicKey publicKey, LMOtsSignature signature, byte[] message) {
		LmsContext ctx = publicKey.CreateOtsContext(signature);
		LmsUtils.ByteArray(message, ctx);
		return ctx.CalculateKc();
	}

	internal static byte[] CalculateKc(LMOtsPublicKey publicKey, LMOtsSignature signature, byte[] Q) {
		LMOtsParameters parameter = publicKey.GetParameter();
		int n = parameter.GetN();
		int w = parameter.GetW();
		int p = parameter.GetP();
		AppendCksm(Q, n, parameter);
		byte[] I = publicKey.GetI();
		int q = publicKey.GetQ();
		IDigest finalContext = DigestUtil.GetDigest(parameter);
		LmsUtils.ByteArray(I, finalContext);
		LmsUtils.U32str(q, finalContext);
		LmsUtils.U16str(D_PBLC, finalContext);
		byte[] tmp = Composer.Compose().Bytes(I).U32str(q).PadUntil(0, ITER_PREV + n).Build();
		int max_digit = (1 << w) - 1;
		byte[] y = signature.GetY();
		IDigest ctx = DigestUtil.GetDigest(parameter);
		for (int i = 0; i < p; i++) {
			Pack.ShortToBigEndian((short)i, tmp, ITER_K);
			JavaSystem.Arraycopy(y, i * n, tmp, ITER_PREV, n);
			int a = Coef(Q, i, w);
			for (int j = a; j < max_digit; j++) {
				tmp[ITER_J] = (byte)j;
				ctx.BlockUpdate(tmp, 0, ITER_PREV + n);
				ctx.DoFinal(tmp, ITER_PREV);
			}
			finalContext.BlockUpdate(tmp, ITER_PREV, n);
		}
		byte[] K = new byte[n];
		finalContext.DoFinal(K, 0);
		return K;
	}
}
