using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Threading;

using Org.BouncyCastle.Tls.Crypto;
using Org.BouncyCastle.Utilities;
using Org.BouncyCastle.Utilities.Date;
using Org.BouncyCastle.Utilities.IO;

namespace Org.BouncyCastle.Tls
{
    partial class TlsProtocol
    {

        /// <summary>Create a new <see cref="TlsProtocol"/>.</summary>
        /// <param name="stream">The stream.</param>
        public TlsProtocol(Stream stream)
            : this(stream, stream)
        {
        }

        internal abstract AbstractTlsContext ContextAdmin { get; }

        /// <exception cref="IOException"/>
        protected virtual void BeginHandshake()
        {
            AbstractTlsContext context = ContextAdmin;
            TlsPeer peer = Peer;

            maxHandshakeMessageSize = TlsUtilities.GetMaxHandshakeMessageSize(peer);
            handshakeTimeout = Timeout.ForWaitMillis(peer.GetHandshakeTimeoutMillis(),
                DateTimeUtilities.CurrentUnixMs());

            handshakeHash = new DeferredHash(context);
            connection_state = CS_START;
            selectedPSK13 = false;

            context.HandshakeBeginning(peer);

            SecurityParameters securityParameters = context.SecurityParameters;

            securityParameters.extendedPadding = peer.ShouldUseExtendedPadding();
        }

        /// <summary>Read data from the network.</summary>
        /// <param name="buffer">The buffer where the data will be copied to.</param>
        /// <returns>The number of bytes read.</returns>
        /// <exception cref="IOException">If something goes wrong during reading data.</exception>
        public virtual int ReadApplicationData(Span<byte> buffer)
        {
            /*
             * A connection that closed or failed during the initial handshake is reported below (EOF or IOException),
             * not as a premature call.
             */
            if (!appDataReady && !closed)
                throw new InvalidOperationException("Cannot read application data until initial handshake completed.");

            while (applicationDataQueue.Available < 1)
            {
                if (closed)
                {
                    if (failed)
                        throw new IOException("Cannot read application data on failed TLS connection");

                    return 0;
                }

                /*
                 * NOTE: Only called more than once when empty records are received, so no special
                 * InterruptedIOException handling is necessary.
                 */
                SafeReadRecord();
            }

            int count = buffer.Length;
            if (count > 0)
            {
                count = System.Math.Min(count, applicationDataQueue.Available);
                applicationDataQueue.RemoveData(buffer[..count], 0);
            }
            return count;
        }

        /// <exception cref="IOException"/>
        protected virtual void SafeWriteRecord(short type, ReadOnlySpan<byte> buffer)
        {
            try
            {
                WriteRecord(type, buffer);
            }
            catch (TlsFatalAlert e)
            {
                HandleException(e.AlertDescription, "Failed to write record", e);
                throw;
            }
            catch (IOException e)
            {
                HandleException(AlertDescription.internal_error, "Failed to write record", e);
                throw;
            }
            catch (Exception e)
            {
                HandleException(AlertDescription.internal_error, "Failed to write record", e);
                throw new TlsFatalAlert(AlertDescription.internal_error, e);
            }
        }

        /// <exception cref="IOException"/>
        protected virtual void WriteRecord(short type, ReadOnlySpan<byte> buffer) =>
            recordStream.WriteRecord(type, buffer);

        /// <summary>Write some application data.</summary>
        /// <param name="buffer">The buffer containing application data to send.</param>
        /// <exception cref="InvalidOperationException">
        /// If called before the initial handshake has completed, on an open connection.
        /// </exception>
        /// <exception cref="IOException">
        /// If connection is already closed, or for encryption or transport errors.
        /// </exception>
        public virtual void WriteApplicationData(ReadOnlySpan<byte> buffer)
        {
            /*
             * A connection that closed or failed during the initial handshake is reported below as an IOException,
             * not as a premature call.
             */
            if (!appDataReady && !closed)
                throw new InvalidOperationException(
                    "Cannot write application data until initial handshake completed.");

            lock (recordWriteLock)
            {
                while (!buffer.IsEmpty)
                {
                    if (closed)
                        throw new IOException("Cannot write application data on closed/failed TLS connection");

                    /*
                     * RFC 5246 6.2.1. Zero-length fragments of Application data MAY be sent as they are
                     * potentially useful as a traffic analysis countermeasure.
                     *
                     * NOTE: Actually, implementations appear to have settled on 1/n-1 record splitting.
                     */
                    if (appDataSplitEnabled)
                    {
                        /*
                         * Protect against known IV attack!
                         *
                         * DO NOT REMOVE THIS CODE, EXCEPT YOU KNOW EXACTLY WHAT YOU ARE DOING HERE.
                         */
                        switch (appDataSplitMode)
                        {
                        case ADS_MODE_0_N_FIRSTONLY:
                        {
                            this.appDataSplitEnabled = false;
                            SafeWriteRecord(ContentType.application_data, ReadOnlySpan<byte>.Empty);
                            break;
                        }
                        case ADS_MODE_0_N:
                        {
                            SafeWriteRecord(ContentType.application_data, ReadOnlySpan<byte>.Empty);
                            break;
                        }
                        case ADS_MODE_1_Nsub1:
                        default:
                        {
                            if (buffer.Length > 1)
                            {
                                SafeWriteRecord(ContentType.application_data, buffer[..1]);
                                buffer = buffer[1..];
                            }
                            break;
                        }
                        }
                    }
                    else if (keyUpdateEnabled)
                    {
                        if (keyUpdatePendingSend)
                        {
                            Send13KeyUpdate(false);
                        }
                        else if (recordStream.NeedsKeyUpdate())
                        {
                            Send13KeyUpdate(true);
                        }
                    }

                    // Fragment data according to the current fragment limit.
                    int toWrite = System.Math.Min(buffer.Length, recordStream.PlaintextLimit);
                    SafeWriteRecord(ContentType.application_data, buffer[..toWrite]);
                    buffer = buffer[toWrite..];
                }
            }
        }

        /// <exception cref="IOException"/>
        protected virtual void ProcessFinishedMessage(MemoryStream buf)
        {
            TlsContext context = Context;
            SecurityParameters securityParameters = context.SecurityParameters;
            bool isServerContext = context.IsServer;

            Span<byte> verify_data = stackalloc byte[securityParameters.VerifyDataLength];
            TlsUtilities.ReadFully(verify_data, buf);

            AssertEmpty(buf);

            byte[] expected_verify_data = TlsUtilities.CalculateVerifyData(context, handshakeHash, !isServerContext);

            /*
             * Compare both checksums.
             */
            if (!Arrays.FixedTimeEquals(expected_verify_data, verify_data))
            {
                /*
                 * Wrong checksum in the finished message.
                 */
                throw new TlsFatalAlert(AlertDescription.decrypt_error);
            }

            securityParameters.peerVerifyData = expected_verify_data;

            if (!securityParameters.IsResumedSession || securityParameters.IsExtendedMasterSecret)
            {
                if (null == securityParameters.LocalVerifyData)
                {
                    securityParameters.tlsUnique = expected_verify_data;
                }
            }
        }

        /// <exception cref="IOException"/>
        protected virtual void Process13FinishedMessage(MemoryStream buf)
        {
            TlsContext context = Context;
            SecurityParameters securityParameters = context.SecurityParameters;
            bool isServerContext = context.IsServer;

            Span<byte> verify_data = stackalloc byte[securityParameters.VerifyDataLength];
            TlsUtilities.ReadFully(verify_data, buf);

            AssertEmpty(buf);

            byte[] expected_verify_data = TlsUtilities.CalculateVerifyData(context, handshakeHash, !isServerContext);

            /*
             * Compare both checksums.
             */
            if (!Arrays.FixedTimeEquals(expected_verify_data, verify_data))
            {
                /*
                 * Wrong checksum in the finished message.
                 */
                throw new TlsFatalAlert(AlertDescription.decrypt_error);
            }

            securityParameters.peerVerifyData = expected_verify_data;
            securityParameters.tlsUnique = null;
        }

        /// <exception cref="IOException"/>
        protected virtual void Receive13KeyUpdate(MemoryStream buf)
        {
            // TODO[tls13] This is interesting enough to notify the TlsPeer for possible logging/vetting

            if (!(appDataReady && keyUpdateEnabled))
                throw new TlsFatalAlert(AlertDescription.unexpected_message);

            short requestUpdate = TlsUtilities.ReadUint8(buf);

            AssertEmpty(buf);

            if (!KeyUpdateRequest.IsValid(requestUpdate))
                throw new TlsFatalAlert(AlertDescription.illegal_parameter);

            bool updateRequested = (KeyUpdateRequest.update_requested == requestUpdate);

            TlsUtilities.Update13TrafficSecretPeer(Context);
            recordStream.NotifyKeyUpdateReceived();

            //this.m_keyUpdatePendingReceive &= updateRequested;
            this.keyUpdatePendingSend |= updateRequested;
        }

        /// <summary>Make sure the <see cref="Stream"/> 'buf' is now empty. Fail otherwise.</summary>
        /// <param name="buf">The <see cref="Stream"/> to check.</param>
        /// <exception cref="IOException"/>
        internal static void AssertEmpty(MemoryStream buf)
        {
            if (buf.Position < buf.Length)
                throw new TlsFatalAlert(AlertDescription.decode_error);
        }

        /// <exception cref="IOException"/>
        internal static IList<SupplementalDataEntry> ReadSupplementalDataMessage(MemoryStream input)
        {
            byte[] supp_data = TlsUtilities.ReadOpaque24(input, 1);

            AssertEmpty(input);

            MemoryStream buf = new MemoryStream(supp_data, false);

            var supplementalData = new List<SupplementalDataEntry>();

            while (buf.Position < buf.Length)
            {
                int supp_data_type = TlsUtilities.ReadUint16(buf);
                byte[] data = TlsUtilities.ReadOpaque16(buf);

                supplementalData.Add(new SupplementalDataEntry(supp_data_type, data));
            }

            return supplementalData;
        }

        /// <exception cref="IOException"/>
        internal static void WriteExtensions(Stream output, IDictionary<int, byte[]> extensions)
        {
            WriteExtensions(output, extensions, 0);
        }

        /// <exception cref="IOException"/>
        internal static void WriteExtensions(Stream output, IDictionary<int, byte[]> extensions, int bindersSize)
        {
            if (null == extensions || extensions.Count < 1)
                return;

            byte[] extBytes = WriteExtensionsData(extensions, bindersSize);

            int lengthWithBinders = extBytes.Length + bindersSize;
            TlsUtilities.CheckUint16(lengthWithBinders);
            TlsUtilities.WriteUint16(lengthWithBinders, output);
            output.Write(extBytes, 0, extBytes.Length);
        }

        /// <exception cref="IOException"/>
        internal static byte[] WriteExtensionsData(IDictionary<int, byte[]> extensions)
        {
            return WriteExtensionsData(extensions, 0);
        }

        /// <exception cref="IOException"/>
        internal static byte[] WriteExtensionsData(IDictionary<int, byte[]> extensions, int bindersSize)
        {
            MemoryStream buf = new MemoryStream();
            WriteExtensionsData(extensions, buf, bindersSize);
            return buf.ToArray();
        }

        /// <exception cref="IOException"/>
        internal static void WriteExtensionsData(IDictionary<int, byte[]> extensions, MemoryStream buf)
        {
            WriteExtensionsData(extensions, buf, 0);
        }

        /// <exception cref="IOException"/>
        internal static void WriteExtensionsData(IDictionary<int, byte[]> extensions, MemoryStream buf, int bindersSize)
        {
            /*
             * NOTE: There are reports of servers that don't accept a zero-length extension as the last
             * one, so we write out any zero-length ones first as a best-effort workaround.
             */
            WriteSelectedExtensions(buf, extensions, true);
            WriteSelectedExtensions(buf, extensions, false);
            WritePreSharedKeyExtension(buf, extensions, bindersSize);
        }

        /// <exception cref="IOException"/>
        internal static void WritePreSharedKeyExtension(MemoryStream buf, IDictionary<int, byte[]> extensions,
            int bindersSize)
        {
            if (extensions.TryGetValue(ExtensionType.pre_shared_key, out var extension_data))
            {
                TlsUtilities.CheckUint16(ExtensionType.pre_shared_key);
                TlsUtilities.WriteUint16(ExtensionType.pre_shared_key, buf);

                int lengthWithBinders = extension_data.Length + bindersSize;
                TlsUtilities.CheckUint16(lengthWithBinders);
                TlsUtilities.WriteUint16(lengthWithBinders, buf);
                buf.Write(extension_data, 0, extension_data.Length);
            }
        }

        /// <exception cref="IOException"/>
        internal static void WriteSelectedExtensions(Stream output, IDictionary<int, byte[]> extensions,
            bool selectEmpty)
        {
            foreach (var extension in extensions)
            {
                int extension_type = extension.Key;

                // NOTE: Must be last; handled by 'WritePreSharedKeyExtension'
                if (ExtensionType.pre_shared_key == extension_type)
                    continue;

                byte[] extension_data = extension.Value;

                if (selectEmpty == (extension_data.Length == 0))
                {
                    TlsUtilities.CheckUint16(extension_type);
                    TlsUtilities.WriteUint16(extension_type, output);
                    TlsUtilities.WriteOpaque16(extension_data, output);
                }
            }
        }

        /// <exception cref="IOException"/>
        internal static void WriteSupplementalData(Stream output, IList<SupplementalDataEntry> supplementalData)
        {
            MemoryStream buf = new MemoryStream();

            foreach (SupplementalDataEntry entry in supplementalData)
            {
                int supp_data_type = entry.DataType;
                TlsUtilities.CheckUint16(supp_data_type);
                TlsUtilities.WriteUint16(supp_data_type, buf);
                TlsUtilities.WriteOpaque16(entry.Data, buf);
            }

            byte[] supp_data = buf.ToArray();

            TlsUtilities.WriteOpaque24(supp_data, output);
        }
    }
}
