using System.Buffers;
using System.Buffers.Text;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text.Json;
using ToxicLifeTerminal.Services.Security.Memory;

namespace ToxicLifeTerminal.Services.Security.Serialization
{
    public static class SecureJsonCodec
    {
        private static readonly JsonReaderOptions StrictReaderOptions = new()
        {
            CommentHandling = JsonCommentHandling.Disallow,
            AllowTrailingCommas = false,
            MaxDepth = 8
        };

        private static readonly JsonWriterOptions CompactWriterOptions = new()
        {
            Indented = false,
            SkipValidation = false
        };

        public static int SerializeCredentials(
            ReadOnlySpan<byte> emailUtf8,
            ReadOnlySpan<byte> passwordUtf8,
            SensitiveBuffer destinationBuffer)
        {
            ArgumentNullException.ThrowIfNull(destinationBuffer);

            var writer = new SensitiveBufferWriter(destinationBuffer);
            using (var jsonWriter = new Utf8JsonWriter(writer, CompactWriterOptions))
            {
                jsonWriter.WriteStartObject();
                jsonWriter.WriteString("email"u8, TrimUtf8Whitespace(emailUtf8));
                jsonWriter.WriteString("password"u8, passwordUtf8);
                jsonWriter.WriteEndObject();
                jsonWriter.Flush();
            }

            return writer.WrittenCount;
        }

        public static int SerializeTwoFactor(
            ReadOnlySpan<byte> tokenFieldNameUtf8,
            ReadOnlySpan<byte> tokenUtf8,
            ReadOnlySpan<byte> totpCodeUtf8,
            SensitiveBuffer destinationBuffer)
        {
            ArgumentNullException.ThrowIfNull(destinationBuffer);

            var writer = new SensitiveBufferWriter(destinationBuffer);
            using (var jsonWriter = new Utf8JsonWriter(writer, CompactWriterOptions))
            {
                jsonWriter.WriteStartObject();
                jsonWriter.WriteString(tokenFieldNameUtf8, TrimUtf8Whitespace(tokenUtf8));
                jsonWriter.WriteString("totpCode"u8, TrimUtf8Whitespace(totpCodeUtf8));
                jsonWriter.WriteEndObject();
                jsonWriter.Flush();
            }

            return writer.WrittenCount;
        }

        public static async Task<int> ReadResponseAsync(
            HttpResponseMessage response,
            SensitiveBuffer destinationBuffer,
            CancellationToken ct)
        {
            ArgumentNullException.ThrowIfNull(response);
            ArgumentNullException.ThrowIfNull(destinationBuffer);

            await using var stream = await response.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
            Memory<byte> writableMemory = destinationBuffer.DangerousGetWritableMemory();
            int maxBytes = writableMemory.Length;
            int totalRead = 0;

            while (totalRead < maxBytes)
            {
                int read = await stream.ReadAsync(writableMemory.Slice(totalRead), ct).ConfigureAwait(false);
                if (read == 0)
                {
                    break;
                }
                totalRead += read;
            }

            if (totalRead == maxBytes)
            {
                byte[] probe = ArrayPool<byte>.Shared.Rent(16);
                try
                {
                    if (await stream.ReadAsync(probe.AsMemory(0, 1), ct).ConfigureAwait(false) > 0)
                    {
                        throw new JsonException("Response payload exceeds maximum allowed security size.");
                    }
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(probe.AsSpan(0, 16));
                    ArrayPool<byte>.Shared.Return(probe);
                }
            }

            return totalRead;
        }

        public static SensitiveBuffer? ExtractField(ReadOnlySpan<byte> utf8Json, ReadOnlySpan<byte> propertyNameUtf8)
        {
            var reader = new Utf8JsonReader(utf8Json, StrictReaderOptions);

            if (!reader.Read() || reader.TokenType != JsonTokenType.StartObject)
            {
                return null;
            }

            ReadOnlySpan<byte> foundValueSpan = default;
            bool isEscaped = false;
            int matchCount = 0;

            while (reader.Read())
            {
                if (reader.CurrentDepth == 1 &&
                    reader.TokenType == JsonTokenType.PropertyName &&
                    reader.ValueTextEquals(propertyNameUtf8))
                {
                    if (!reader.Read() || reader.TokenType != JsonTokenType.String)
                    {
                        return null;
                    }

                    matchCount++;
                    if (matchCount > 1)
                    {
                        return null;
                    }

                    foundValueSpan = reader.ValueSpan;
                    isEscaped = reader.ValueIsEscaped;
                }
            }

            if (matchCount != 1)
            {
                return null;
            }

            if (isEscaped)
            {
                return ExtractUnescapedField(utf8Json, propertyNameUtf8, foundValueSpan.Length);
            }

            return SensitiveBuffer.FromReadOnlySpan(foundValueSpan);
        }

        private static SensitiveBuffer? ExtractUnescapedField(
            ReadOnlySpan<byte> utf8Json,
            ReadOnlySpan<byte> propertyNameUtf8,
            int maxByteLength)
        {
            var reader = new Utf8JsonReader(utf8Json, StrictReaderOptions);
            if (!reader.Read() || reader.TokenType != JsonTokenType.StartObject)
            {
                return null;
            }

            bool found = false;

            while (reader.Read())
            {
                if (reader.CurrentDepth == 1 &&
                    reader.TokenType == JsonTokenType.PropertyName &&
                    reader.ValueTextEquals(propertyNameUtf8))
                {
                    if (!reader.Read() || reader.TokenType != JsonTokenType.String)
                    {
                        return null;
                    }

                    found = true;
                    break;
                }
            }

            if (!found)
            {
                return null;
            }

            Span<byte> unescaped = maxByteLength <= 512
                ? stackalloc byte[maxByteLength]
                : new byte[maxByteLength];

            try
            {
                int written = reader.CopyString(unescaped);
                return SensitiveBuffer.FromReadOnlySpan(unescaped[..written]);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(unescaped);
            }
        }

        public static bool TryDecodeBase64Field(
            ReadOnlySpan<byte> utf8Json,
            ReadOnlySpan<byte> propertyNameUtf8,
            Span<byte> destination)
        {
            var reader = new Utf8JsonReader(utf8Json, StrictReaderOptions);

            if (!reader.Read() || reader.TokenType != JsonTokenType.StartObject)
            {
                CryptographicOperations.ZeroMemory(destination);
                return false;
            }

            int matchCount = 0;
            const int MaxEscapedBase64Length = 1024;
            Span<byte> stackBuffer = stackalloc byte[MaxEscapedBase64Length];

            try
            {
                while (reader.Read())
                {
                    if (reader.CurrentDepth == 1 &&
                        reader.TokenType == JsonTokenType.PropertyName &&
                        reader.ValueTextEquals(propertyNameUtf8))
                    {
                        if (!reader.Read() || reader.TokenType != JsonTokenType.String)
                        {
                            CryptographicOperations.ZeroMemory(destination);
                            return false;
                        }

                        matchCount++;
                        if (matchCount > 1)
                        {
                            CryptographicOperations.ZeroMemory(destination);
                            return false;
                        }

                        bool decodedOk;
                        if (reader.ValueIsEscaped)
                        {
                            int maxLen = reader.ValueSpan.Length;
                            if (maxLen > 1024)
                            {
                                CryptographicOperations.ZeroMemory(destination);
                                return false;
                            }

                            Span<byte> unescapedBase64 = stackBuffer[..maxLen];
                            try
                            {
                                int written = reader.CopyString(unescapedBase64);
                                decodedOk = DecodeBase64Exact(unescapedBase64[..written], destination);
                            }
                            finally
                            {
                                CryptographicOperations.ZeroMemory(unescapedBase64);
                            }
                        }
                        else
                        {
                            decodedOk = DecodeBase64Exact(reader.ValueSpan, destination);
                        }

                        if (!decodedOk)
                        {
                            CryptographicOperations.ZeroMemory(destination);
                            return false;
                        }
                    }
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(stackBuffer);
            }

            if (matchCount != 1)
            {
                CryptographicOperations.ZeroMemory(destination);
                return false;
            }

            return true;
        }

        private static bool DecodeBase64Exact(ReadOnlySpan<byte> base64Utf8, Span<byte> destination)
        {
            OperationStatus status = Base64.DecodeFromUtf8(
                base64Utf8,
                destination,
                out int bytesConsumed,
                out int bytesWritten);

            return status == OperationStatus.Done
                   && bytesConsumed == base64Utf8.Length
                   && bytesWritten == destination.Length;
        }

        private static ReadOnlySpan<byte> TrimUtf8Whitespace(ReadOnlySpan<byte> span)
        {
            int start = 0;
            while (start < span.Length && span[start] <= 0x20)
            {
                start++;
            }

            int end = span.Length - 1;
            while (end >= start && span[end] <= 0x20)
            {
                end--;
            }

            return span[start..(end + 1)];
        }
    }
}
