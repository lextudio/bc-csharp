namespace Org.BouncyCastle.Pqc.Crypto.SphincsPlus;

using Sharpen;

internal partial class NodeEntry {
	internal readonly byte[] nodeValue;

	internal readonly int nodeHeight;

	internal NodeEntry(byte[] nodeValue, uint nodeHeight) {
		int nodeHeight_ = unchecked((int)(nodeHeight));
		this.nodeValue = nodeValue;
		this.nodeHeight = nodeHeight_;
	}
}
