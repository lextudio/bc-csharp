namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;
using IHashAlgorithmTags = Org.BouncyCastle.Bcpg.IHashAlgorithmTags;
using Integers = Org.BouncyCastle.Utilities.Integers;
using Properties = Org.BouncyCastle.Utilities.Properties;
using S2k = Org.BouncyCastle.Bcpg.S2k;
using SymmetricKeyUtilities = Org.BouncyCastle.Bcpg.SymmetricKeyUtilities;

/*
 * Basic utility class
 */
public partial class PgpUtilities : IHashAlgorithmTags {
	// Property names mirror org.bouncycastle.crypto.params.Argon2Parameters.MAX_MEMORY_EXP / MAX_PASSES /
	// MAX_PARALLELISM. They are referenced here as plain strings (rather than via the Argon2Parameters
	// constants) so that this top-level operator class does not import org.bouncycastle.crypto.* - the
	// Argon2 cost clamp is policy on untrusted packet data and must run here, before any backend.
	private const string MAX_MEMORY_EXP = "org.bouncycastle.argon2.max_memory_exp";

	private const string MAX_PASSES = "org.bouncycastle.argon2.max_passes";

	private const string MAX_PARALLELISM = "org.bouncycastle.argon2.max_parallelism";

	internal static byte[] MakeKeyFromPassPhrase(IPgps2kCalculator s2kCalculator, int algorithm, S2k s2k, char[] passPhrase) {
		int keySize = GetKeySize((global::Org.BouncyCastle.Bcpg.SymmetricKeyAlgorithmTag)(algorithm));
		if (s2k != null) {
			if (s2k.Type == S2k.Argon2) {
				if (s2kCalculator == null) {
					throw new PgpException("no PGPS2KCalculator configured for Argon2 S2K");
				}
				CheckLimits();
				int memorySizeExponent = s2k.GetMemorySizeExponent();
				// The passes, parallelism and memory-size fields are one-byte values taken verbatim from
				// the (unauthenticated) S2K packet, and Argon2 must run before the message can be
				// authenticated. Clamp all three to conservative, property-overridable maxima so a single
				// decrypt attempt cannot be driven into a huge allocation or unbounded CPU work. The clamp
				// stays here (above the backend) so the .bc / .jcajce calculators cannot diverge on it.
				// RFC 9580 sec. 3.7.1.4 + RFC 9106 sec. 3.1: memory size m = 2^memorySizeExponent
				// KiB must satisfy m >= 8*p, i.e. memorySizeExponent >= 3 + ceil(log2(p)).
				// For p >= 1 this is 3 + bitLen(p - 1).
				if (memorySizeExponent < 3 + Integers.BitLength(s2k.GetParallelism() - 1) || memorySizeExponent > Properties.AsInteger(MAX_MEMORY_EXP, 24)) {
					throw new PgpException("memory size exponent out of range");
				}
				if (s2k.GetPasses() < 1 || s2k.GetPasses() > Properties.AsInteger(MAX_PASSES, 10)) {
					throw new PgpException("passes out of range");
				}
				if (s2k.GetParallelism() < 1 || s2k.GetParallelism() > Properties.AsInteger(MAX_PARALLELISM, 16)) {
					throw new PgpException("parallelism out of range");
				}
				return s2kCalculator.MakeKey(passPhrase, s2k, (keySize + 7) / 8);
			}
			else if (((int)s2k.HashAlgorithm) != s2kCalculator.GetType()) {
				throw new PgpException("s2k/digestCalculator mismatch");
			}
		}
		else {
			if (IHashAlgorithmTags.MD5 != s2kCalculator.GetType()) {
				throw new PgpException("digestCalculator not for MD5");
			}
		}
		return s2kCalculator.MakeKey(passPhrase, s2k, (keySize + 7) / 8);
	}

	private static int GetKeySize(global::Org.BouncyCastle.Bcpg.SymmetricKeyAlgorithmTag algorithm) {
		int algorithm_ = ((int)algorithm);
		int keySize;
		try {
			keySize = SymmetricKeyUtilities.GetKeyLengthInBits((global::Org.BouncyCastle.Bcpg.SymmetricKeyAlgorithmTag)(algorithm_));
		}
		catch (System.ArgumentException e) {
			throw new PgpException("unknown symmetric algorithm: " + algorithm_);
		}
		return keySize;
	}

	public partial class HashBasedS2kCalculator : IPgps2kCalculator {
		internal IPgpDigestCalculator digCalc;

		internal HashBasedS2kCalculator(IPgpDigestCalculator digCalc) {
			this.digCalc = digCalc;
		}

		public virtual int GetType() {
			return digCalc.GetAlgorithm();
		}

		internal byte[] MakeKeyFromCalculator(IPgpDigestCalculator digestCalculator, S2k s2k, char[] passPhrase, int keyLen) {
			byte[] pBytes = global::Org.BouncyCastle.Utilities.Strings.ToUtf8ByteArray(passPhrase);
			byte[] keyBytes = new byte[keyLen];
			int generatedBytes = 0;
			int loopCount = 0;
			OutputStream dOut = digestCalculator.GetOutputStream();
			try {
				byte[] iv = s2k != null ? s2k.GetIV() : null;
				while (generatedBytes < keyBytes.Length) {
					for (int i = 0; i != loopCount; i++) {
						dOut.Write(0);
					}
					if (s2k != null) {
						switch (s2k.Type) {
						case S2k.Simple:
							dOut.Write(pBytes);
							break;
						case S2k.Salted:
							dOut.Write(iv);
							dOut.Write(pBytes);
							break;
						case S2k.SaltedAndIterated:
							long count = s2k.IterationCount;
							dOut.Write(iv);
							dOut.Write(pBytes);
							count -= iv.Length + pBytes.Length;
							while (count > 0) {
								if (count < iv.Length) {
									dOut.Write(iv, 0, (int)count);
									break;
								}
								else {
									dOut.Write(iv);
									count -= iv.Length;
								}
								if (count < pBytes.Length) {
									dOut.Write(pBytes, 0, (int)count);
									count = 0;
								}
								else {
									dOut.Write(pBytes);
									count -= pBytes.Length;
								}
							}
							break;
						default:
							throw new PgpException("unknown S2K type: " + s2k.Type);
						}
					}
					else {
						dOut.Write(pBytes);
					}
					dOut.Close();
					byte[] dig = digestCalculator.GetDigest();
					int toCopy = JavaMath.Min(dig.Length, keyBytes.Length - generatedBytes);
					JavaSystem.Arraycopy(dig, 0, keyBytes, generatedBytes, toCopy);
					generatedBytes += toCopy;
					loopCount++;
				}
			}
			catch (System.IO.IOException e) {
				throw new PgpException("exception calculating digest: " + e.Message, e);
			}
			for (int i = 0; i != pBytes.Length; i++) {
				pBytes[i] = 0;
			}
			return keyBytes;
		}

		public virtual byte[] MakeKey(char[] passPhrase, S2k s2k, int keyLen) {
			return MakeKeyFromCalculator(digCalc, s2k, passPhrase, keyLen);
		}
	}
}
