namespace Org.BouncyCastle.Crypto.Signers.SlhDsa;

using Org.BouncyCastle.Sharpen;

internal partial class NodeEntry {
	internal readonly byte[] m_nodeValue;

	internal readonly int m_nodeHeight;

	internal NodeEntry(byte[] nodeValue, uint nodeHeight) {
		int nodeHeight_ = unchecked((int)(nodeHeight));
		this.m_nodeValue = nodeValue;
		this.m_nodeHeight = nodeHeight_;
	}
}
