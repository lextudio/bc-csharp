using System;
using System.Diagnostics;
using System.IO;
using System.Net.Sockets;

using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Tls
{
    partial class DtlsTransport
    {

        /// <exception cref="IOException"/>
        public virtual int Receive(Span<byte> buffer, int waitMillis)
        {
            return Receive(buffer, waitMillis, null);
        }

        // TODO[api] Add to DatagramTransport (with a default null parameter)
        /// <remarks>
        /// A <paramref name="waitMillis"/> of zero is interpreted as an infinite timeout.
        /// </remarks>
        /// <exception cref="IOException"/>
        public virtual int Receive(Span<byte> buffer, int waitMillis, IDtlsRecordCallback recordCallback)
        {
            if (waitMillis < 0)
                throw new ArgumentException("cannot be negative", nameof(waitMillis));

            try
            {
                return recordLayer.Receive(buffer, waitMillis, recordCallback);
            }
            catch (TlsFatalAlertReceived)
            {
                Debug.Assert(recordLayer.IsFailed);
                throw;
            }
            catch (TlsFatalAlert fatalAlert)
            {
                recordLayer.Fail(fatalAlert.AlertDescription);
                throw;
            }
            catch (TlsTimeoutException)
            {
                throw;
            }
            catch (SocketException e)
            {
                if (TlsUtilities.IsTimeout(e))
                    throw;

                recordLayer.Fail(AlertDescription.internal_error);
                throw new TlsFatalAlert(AlertDescription.internal_error, e);
            }
            // TODO[tls-port] Can we support interrupted IO on .NET?
            //catch (InterruptedIOException)
            //{
            //    throw;
            //}
            catch (IOException)
            {
                recordLayer.Fail(AlertDescription.internal_error);
                throw;
            }
            catch (Exception e)
            {
                recordLayer.Fail(AlertDescription.internal_error);
                throw new TlsFatalAlert(AlertDescription.internal_error, e);
            }
        }

        // TODO[api] Add to DatagramTransport
        /// <exception cref="IOException"/>
        public virtual int ReceivePending(Span<byte> buffer, IDtlsRecordCallback recordCallback = null)
        {
            try
            {
                return recordLayer.ReceivePending(buffer, recordCallback);
            }
            catch (TlsFatalAlertReceived)
            {
                Debug.Assert(recordLayer.IsFailed);
                throw;
            }
            catch (TlsFatalAlert fatalAlert)
            {
                recordLayer.Fail(fatalAlert.AlertDescription);
                throw;
            }
            catch (TlsTimeoutException)
            {
                throw;
            }
            catch (SocketException e)
            {
                if (TlsUtilities.IsTimeout(e))
                    throw;

                recordLayer.Fail(AlertDescription.internal_error);
                throw new TlsFatalAlert(AlertDescription.internal_error, e);
            }
            // TODO[tls-port] Can we support interrupted IO on .NET?
            //catch (InterruptedIOException)
            //{
            //    throw;
            //}
            catch (IOException)
            {
                recordLayer.Fail(AlertDescription.internal_error);
                throw;
            }
            catch (Exception e)
            {
                recordLayer.Fail(AlertDescription.internal_error);
                throw new TlsFatalAlert(AlertDescription.internal_error, e);
            }
        }

        /// <inheritdoc/>
        public virtual void Send(ReadOnlySpan<byte> buffer)
        {
            try
            {
                recordLayer.Send(buffer);
            }
            catch (TlsFatalAlert fatalAlert)
            {
                recordLayer.Fail(fatalAlert.AlertDescription);
                throw;
            }
            catch (TlsTimeoutException)
            {
                throw;
            }
            catch (SocketException e)
            {
                if (TlsUtilities.IsTimeout(e))
                    throw;

                recordLayer.Fail(AlertDescription.internal_error);
                throw new TlsFatalAlert(AlertDescription.internal_error, e);
            }
            // TODO[tls-port] Can we support interrupted IO on .NET?
            //catch (InterruptedIOException)
            //{
            //    throw;
            //}
            catch (IOException)
            {
                recordLayer.Fail(AlertDescription.internal_error);
                throw;
            }
            catch (Exception e)
            {
                recordLayer.Fail(AlertDescription.internal_error);
                throw new TlsFatalAlert(AlertDescription.internal_error, e);
            }
        }
    }
}
