namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using IDerivationParameters = Org.BouncyCastle.Crypto.IDerivationParameters;

/// <summary>Parameter class for the HKDFBytesGenerator class.</summary>
public partial class HkdfParameters : IDerivationParameters {
	private readonly byte[] ikm;

	private readonly bool skipExtract;

	private readonly byte[] salt;

	private readonly byte[] info;

	private HkdfParameters(byte[] ikm, bool skip, byte[] salt, byte[] info) {
		if (ikm == null) {
			throw new System.ArgumentException("IKM (input keying material) should not be null");
		}
		this.ikm = Arrays.Clone(ikm);
		this.skipExtract = skip;
		if (salt == null || salt.Length == 0) {
			this.salt = null;
		}
		else {
			this.salt = Arrays.Clone(salt);
		}
		if (info == null) {
			this.info = new byte[0];
		}
		else {
			this.info = Arrays.Clone(info);
		}
	}

	/// <summary>
	/// Generates parameters for HKDF, specifying both the optional salt and
	/// optional info. Step 1: Extract won't be skipped.
	/// </summary>
	/// <param name="ikm">the input keying material or seed</param>
	/// <param name="salt">the salt to use, may be null for a salt for hashLen zeros</param>
	/// <param name="info">the info to use, may be null for an info field of zero bytes</param>
	public HkdfParameters(byte[] ikm, byte[] salt, byte[] info) : this(ikm, false, salt, info) {
	}

	/// <summary>
	/// Factory method that makes the HKDF skip the extract part of the key
	/// derivation function.
	/// </summary>
	/// <param name="ikm">
	/// the input keying material or seed, directly used for step 2:
	///             Expand
	/// </param>
	/// <param name="info">the info to use, may be null for an info field of zero bytes</param>
	/// <returns>HKDFParameters that makes the implementation skip step 1</returns>
	public static HkdfParameters SkipExtractParameters(byte[] ikm, byte[] info) {
		return new HkdfParameters(ikm, true, null, info);
	}

	public static HkdfParameters DefaultParameters(byte[] ikm) {
		return new HkdfParameters(ikm, false, null, null);
	}

	/// <summary>Returns the input keying material or seed.</summary>
	/// <value>the keying material</value>
	public virtual byte[] Ikm {
		get {
			return Arrays.Clone(ikm);
		}
	}

	/// <summary>Returns if step 1: expand has to be skipped or not</summary>
	/// <returns>true for skipping, false for no skipping of step 1</returns>
	public virtual bool SkipExtract {
		get {
			return skipExtract;
		}
	}

	/// <summary>
	/// Returns the salt, or null if the salt should be generated as a byte array
	/// of HashLen zeros.
	/// </summary>
	/// <value>the salt, or null</value>
	public virtual byte[] Salt {
		get {
			return Arrays.Clone(salt);
		}
	}

	/// <summary>Returns the info field, which may be empty (null is converted to empty).</summary>
	/// <value>the info field, never null</value>
	public virtual byte[] Info {
		get {
			return Arrays.Clone(info);
		}
	}
}
