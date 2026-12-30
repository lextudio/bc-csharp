namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;
using BcpgInputStream = Org.BouncyCastle.Bcpg.BcpgInputStream;

internal partial class Utilities {
	internal static BcpgInputStream CreateBcpgInputStream(System.IO.Stream pgIn, global::Org.BouncyCastle.Bcpg.PacketTag tag1) {
		InputStream pgIn_ = Org.BouncyCastle.Sharpen.InputStream.From(pgIn);
		int tag1_ = ((int)tag1);
		BcpgInputStream bcIn = BcpgInputStream.Wrap(pgIn_);
		int nextTag = ((int)bcIn.NextPacketTag());
		if (nextTag == tag1_) {
			return bcIn;
		}
		throw new System.IO.IOException("unexpected tag " + nextTag + " encountered");
	}

	internal static BcpgInputStream CreateBcpgInputStream(System.IO.Stream pgIn, global::Org.BouncyCastle.Bcpg.PacketTag tag1, global::Org.BouncyCastle.Bcpg.PacketTag tag2) {
		InputStream pgIn_ = Org.BouncyCastle.Sharpen.InputStream.From(pgIn);
		int tag1_ = ((int)tag1);
		int tag2_ = ((int)tag2);
		BcpgInputStream bcIn = BcpgInputStream.Wrap(pgIn_);
		int nextTag = ((int)bcIn.NextPacketTag());
		if (nextTag == tag1_ || nextTag == tag2_) {
			return bcIn;
		}
		throw new System.IO.IOException("unexpected tag " + nextTag + " encountered");
	}

	internal static void EncodePgpSignatures(System.IO.Stream stream, System.Collections.Generic.IEnumerable<global::Org.BouncyCastle.Bcpg.OpenPgp.PgpSignature> sigs, bool forTransfer) {
		OutputStream stream_ = Org.BouncyCastle.Sharpen.OutputStream.From(stream);
		List<PgpSignature> sigs_ = Org.BouncyCastle.Sharpen.NetCollections.From(sigs, (List<PgpSignature>)null);
		for (int i = 0; i != sigs_.Size(); i++) {
			((PgpSignature)sigs_.Get(i)).Encode(stream_, forTransfer);
		}
	}
}
