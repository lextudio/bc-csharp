using System;

namespace Org.BouncyCastle.Tls
{
    partial class DtlsRequest
    {

        internal ClientHello ClientHello
        {
            get { return clientHello; }
        }

        internal byte[] Message
        {
            get { return message; }
        }

        internal int MessageSeq
        {
            get { return TlsUtilities.ReadUint16(message, 4); }
        }

        internal long RecordSeq
        {
            get { return recordSeq; }
        }
    }
}
