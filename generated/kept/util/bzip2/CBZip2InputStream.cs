/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements. See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License. You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *
 */

/*
 * This package is based on the work done by Keiron Liddle, Aftex Software
 * <keiron@aftexsw.com> to whom the Ant project is very grateful for his
 * great code.
 */

using System;
using System.Diagnostics;
using System.IO;

using Org.BouncyCastle.Utilities.IO;

namespace Org.BouncyCastle.Utilities.Bzip2
{
    partial class CBZip2InputStream
    {

        public override int Read(Span<byte> buffer)
        {
            /*
             * Same loop as the array overload above, for the same reason: the base class implementation would return
             * partial data if/when ReadByte throws, and the two overloads must not disagree about that.
             */
            int count = buffer.Length, pos = 0;
            while (pos < count)
            {
                int b = ReadByte();
                if (b < 0)
                    break;

                buffer[pos++] = (byte)b;
            }
            return pos;
        }

        /// <summary>Dispose of this stream without disposing of the underlying stream.</summary>
        /// <param name="disposing">true when called from <c>Dispose</c>, false when called from a finalizer.</param>
        protected void Detach(bool disposing)
        {
            if (disposing)
            {
                ImplDisposing(disposeInput: false);
            }
            base.Dispose(disposing);
        }

        /// <inheritdoc/>
        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                ImplDisposing(disposeInput: true);
            }
            base.Dispose(disposing);
        }

        private void ImplDisposing(bool disposeInput)
        {
            if (this.bsStream != null)
            {
                if (disposeInput)
                {
                    this.bsStream.Dispose();
                }
                this.bsStream = null;
            }
        }

        internal static int[][] CreateIntArray(int n1, int n2)
        {
            int[][] a = new int[n1][];
            for (int k = 0; k < n1; ++k)
            {
                a[k] = new int[n2];
            }
            return a;
        }
    }

    /// <summary>A <see cref="CBZip2InputStream"/> that leaves the underlying stream open when it is disposed.</summary>
    public class CBZip2InputStreamLeaveOpen
        : CBZip2InputStream
    {
        /// <summary>Create a new <see cref="CBZip2InputStreamLeaveOpen"/>.</summary>
        /// <param name="outStream">The output stream.</param>
        public CBZip2InputStreamLeaveOpen(Stream outStream)
            : base(outStream)
        {
        }

        /// <inheritdoc/>
        protected override void Dispose(bool disposing)
        {
            Detach(disposing);
        }
    }
}
