using System;
using System.Collections.Generic;
using System.IO;

using Org.BouncyCastle.Utilities.Date;

namespace Org.BouncyCastle.Tls
{
    partial class DtlsReliableHandshake
    {

        /// <exception cref="IOException"/>
        private Message ImplExpectMessage(short msg_type)
        {
            Message message = ImplReceiveMessage();
            if (message.Type != msg_type)
                throw new TlsFatalAlert(AlertDescription.unexpected_message);

            return message;
        }

        private static bool CheckAll(Dictionary<int, DtlsReassembler> inboundFlight)
        {
            foreach (DtlsReassembler r in inboundFlight.Values)
            {
                if (r.GetBodyIfComplete() == null)
                    return false;
            }
            return true;
        }

        private static void ResetAll(Dictionary<int, DtlsReassembler> inboundFlight)
        {
            foreach (DtlsReassembler r in inboundFlight.Values)
            {
                r.Reset();
            }
        }

        internal class RecordLayerBuffer
            : MemoryStream
        {
            internal RecordLayerBuffer(int size)
                : base(size)
            {
            }

            internal void SendToRecordLayer(DtlsRecordLayer recordLayer)
            {
                byte[] buf = GetBuffer();
                int bufLen = Convert.ToInt32(Length);

                recordLayer.Send(buf, 0, bufLen);
                Dispose();
            }
        }

        internal class Retransmit
            : DtlsHandshakeRetransmit
        {
            private readonly DtlsReliableHandshake m_outer;

            internal Retransmit(DtlsReliableHandshake outer)
            {
                m_outer = outer;
            }

            public void ReceivedHandshakeRecord(int epoch, byte[] buf, int off, int len) =>
                m_outer.ProcessRecord(0, epoch, buf, off, len);
        }
    }
}
