namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;
using Properties = Org.BouncyCastle.Utilities.Properties;
using SignaturePacket = Org.BouncyCastle.Bcpg.SignaturePacket;
using UserAttributeSubpacket = Org.BouncyCastle.Bcpg.UserAttributeSubpacket;

public abstract partial class PgpDefaultSignatureGenerator {
	protected byte lastb;

	protected OutputStream sigOut;

	protected internal int sigType;

	protected readonly int version;

	/*
	 * Verification only: a second stream fed the pre-1.87 canonical text form, in which a bare CR
	 * was hashed as CR LF, or null if no such fallback is wanted. See {@link #update(byte)}.
	 */
	protected OutputStream legacyTextSigOut;

	/*
	 * Set once the text-mode input has contained a CR not followed by LF, the only input on which
	 * the current and the legacy canonical text forms differ.
	 */
	protected bool sawBareCR;

	public PgpDefaultSignatureGenerator(int version) {
		this.version = version;
	}

	/*
	 * Reset the text canonicalisation state for a new signature calculation.
	 */
	protected virtual void ResetTextState() {
		lastb = 0;
		sawBareCR = false;
		legacyTextSigOut = null;
	}

	/*
	 * Update the signature with a byte of the signed data.
	 * <p>
	 * For a text signature (type 0x01) the data is hashed in canonical text form, as RFC 9580
	 * sec. 5.2.1.2 describes: a LF not preceded by a CR is hashed as CR LF, and every other byte,
	 * a CR not followed by a LF included, is hashed unaltered. A bare CR is therefore not a line
	 * ending, which is what GnuPG, GopenPGP, OpenPGP.js, rpgpie, RNP and PGPy do (github #2553).
	 * Releases before 1.87 hashed a bare CR as CR LF; when verifying, that form is also accepted
	 * unless {@link org.bouncycastle.util.Properties#OPENPGP_TEXT_SIG_ALLOW_LEGACY_CR} is set to
	 * false.
	 * </p>
	 */
	public virtual void Update(byte b) {
		if (sigType == PgpSignature.CanonicalTextDocument) {
			if (lastb == '\r' && b != '\n') {
				sawBareCR = true;
			}
			if (b == '\n' && lastb != '\r') {
				ByteUpdate(sigOut, unchecked((byte)('\r')));
				ByteUpdate(sigOut, unchecked((byte)('\n')));
			}
			else {
				ByteUpdate(sigOut, b);
			}
			if (legacyTextSigOut != null) {
				LegacyTextUpdate(b);
			}
			lastb = b;
		}
		else {
			ByteUpdate(sigOut, b);
		}
	}

	// the pre-1.87 canonical text form: CR, LF and CR LF are all hashed as CR LF.
	private void LegacyTextUpdate(byte b) {
		if (b == '\r') {
			ByteUpdate(legacyTextSigOut, unchecked((byte)('\r')));
			ByteUpdate(legacyTextSigOut, unchecked((byte)('\n')));
		}
		else if (b == '\n') {
			if (lastb != '\r') {
				ByteUpdate(legacyTextSigOut, unchecked((byte)('\r')));
				ByteUpdate(legacyTextSigOut, unchecked((byte)('\n')));
			}
		}
		else {
			ByteUpdate(legacyTextSigOut, b);
		}
	}

	/*
	 * Return true if the text-mode data hashed so far is one the legacy canonical text form
	 * hashes differently - that is, it holds a bare CR, a trailing CR included.
	 */
	protected virtual bool IsLegacyTextFormDifferent() {
		return sawBareCR || lastb == '\r';
	}

	/*
	 * Return true if a text signature should also be checked against the pre-1.87 canonical text
	 * form (see {@link #update(byte)}).
	 */
	protected static bool IsLegacyTextFormAllowed() {
		return Properties.IsOverrideSet(Properties.OPENPGP_TEXT_SIG_ALLOW_LEGACY_CR, true);
	}

	/*
	 * Second chance for a text signature that did not verify over the current canonical form:
	 * check it over the legacy form, if a legacy hash was kept and the data is one on which the two
	 * forms differ (on any other data they are the same bytes, so the answer cannot change).
	 */
	protected virtual bool VerifyLegacyTextForm(IPgpContentVerifier legacyVerifier, byte[] trailer, byte[] signature) {
		if (legacyVerifier == null || legacyTextSigOut == null || !IsLegacyTextFormDifferent()) {
			return false;
		}
		try {
			legacyTextSigOut.Write(trailer);
			legacyTextSigOut.Close();
		}
		catch (System.IO.IOException e) {
			throw new PgpException(e.Message, e);
		}
		return legacyVerifier.Verify(signature);
	}

	public virtual void Update(byte[] b) {
		this.Update(b, 0, b.Length);
	}

	public virtual void Update(byte[] b, int off, int len) {
		if (sigType == PgpSignature.CanonicalTextDocument) {
			int finish = off + len;
			for (int i = off; i != finish; i++) {
				this.Update(b[i]);
			}
		}
		else {
			BlockUpdate(b, off, len);
		}
	}

	private static void ByteUpdate(OutputStream @out, byte b) {
		try {
			@out.Write((sbyte)b);
		}
		catch (System.IO.IOException e) {
			throw new PgpRuntimeOperationException(e.Message, e);
		}
	}

	protected virtual void BlockUpdate(byte[] block, int off, int len) {
		try {
			sigOut.Write(block, off, len);
		}
		catch (System.IO.IOException e) {
			throw new PgpRuntimeOperationException("unable to update signature: " + e.Message, e);
		}
	}

	protected virtual void UpdateWithIdData(int header, byte[] idBytes) {
		this.Update((byte)header);
		this.Update((byte)(idBytes.Length >> 24));
		this.Update((byte)(idBytes.Length >> 16));
		this.Update((byte)(idBytes.Length >> 8));
		this.Update((byte)idBytes.Length);
		this.Update(idBytes);
	}

	protected virtual void UpdateWithPublicKey(PgpPublicKey key) {
		byte[] keyBytes = GetEncodedPublicKey(key);
		if (version == SignaturePacket.Version4) {
			this.Update(unchecked((byte)(0x99)));
			this.Update((byte)(keyBytes.Length >> 8));
			this.Update((byte)keyBytes.Length);
		}
		else if (version == SignaturePacket.Version5) {
			this.Update(unchecked((byte)(0x9A)));
			this.Update((byte)(keyBytes.Length >> 24));
			this.Update((byte)(keyBytes.Length >> 16));
			this.Update((byte)(keyBytes.Length >> 8));
			this.Update((byte)keyBytes.Length);
		}
		else if (version == SignaturePacket.Version6) {
			this.Update(unchecked((byte)(0x9B)));
			this.Update((byte)(keyBytes.Length >> 24));
			this.Update((byte)(keyBytes.Length >> 16));
			this.Update((byte)(keyBytes.Length >> 8));
			this.Update((byte)keyBytes.Length);
		}
		this.Update(keyBytes);
	}

	private byte[] GetEncodedPublicKey(PgpPublicKey pubKey) {
		byte[] keyBytes;
		try {
			keyBytes = pubKey.publicPk.GetEncodedContents();
		}
		catch (System.IO.IOException e) {
			throw new PgpException("exception preparing key.", e);
		}
		return keyBytes;
	}

	protected virtual void GetAttributesHash(PgpUserAttributeSubpacketVector userAttributes) {
		//
		// hash in the attributes
		//
		try {
			ByteArrayOutputStream bOut = new ByteArrayOutputStream();
			UserAttributeSubpacket[] packets = userAttributes.ToSubpacketArray();
			for (int i = 0; i != packets.Length; i++) {
				packets[i].Encode(bOut);
			}
			UpdateWithIdData(0xd1, bOut.ToByteArray());
		}
		catch (System.IO.IOException e) {
			throw new PgpException("cannot encode subpacket array", e);
		}
	}
}
