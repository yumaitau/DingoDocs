package objstore

import (
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"

	"dingodocs/internal/storage"
)

// S3API is the subset of *s3.Client the provider uses (fakeable in tests).
type S3API interface {
	PutObject(context.Context, *s3.PutObjectInput, ...func(*s3.Options)) (*s3.PutObjectOutput, error)
	GetObject(context.Context, *s3.GetObjectInput, ...func(*s3.Options)) (*s3.GetObjectOutput, error)
	DeleteObject(context.Context, *s3.DeleteObjectInput, ...func(*s3.Options)) (*s3.DeleteObjectOutput, error)
	HeadObject(context.Context, *s3.HeadObjectInput, ...func(*s3.Options)) (*s3.HeadObjectOutput, error)
	HeadBucket(context.Context, *s3.HeadBucketInput, ...func(*s3.Options)) (*s3.HeadBucketOutput, error)
	ListObjectVersions(context.Context, *s3.ListObjectVersionsInput, ...func(*s3.Options)) (*s3.ListObjectVersionsOutput, error)
}

// S3 mirrors S3StorageProvider (s3 | minio | r2).
type S3 struct {
	name    string
	bucket  string
	client  S3API
	presign *s3.PresignClient
}

// S3Settings are the environment values S3StorageProvider read.
type S3Settings struct {
	Bucket, Region, Endpoint, AccessKeyID, SecretAccessKey string
	ForcePathStyle                                         bool
}

// S3SettingsFrom reads S3_* through getenv; region overrides S3_REGION
// (storageForRegion).
func S3SettingsFrom(name string, getenv func(string) string, region string) (S3Settings, error) {
	s := S3Settings{
		Bucket:         getenv("S3_BUCKET"),
		Region:         getenv("S3_REGION"),
		Endpoint:       getenv("S3_ENDPOINT"),
		ForcePathStyle: name == "minio" || getenv("S3_FORCE_PATH_STYLE") == "true",
	}
	if s.Bucket == "" {
		return s, errors.New("S3_BUCKET is required")
	}
	if region != "" {
		s.Region = region
	}
	if s.Region == "" {
		s.Region = "us-east-1"
	}
	if id := getenv("S3_ACCESS_KEY_ID"); id != "" {
		secret := getenv("S3_SECRET_ACCESS_KEY")
		if secret == "" {
			return s, errors.New("S3_SECRET_ACCESS_KEY is required")
		}
		s.AccessKeyID, s.SecretAccessKey = id, secret
	}
	return s, nil
}

// NewS3 builds the provider with the default AWS credential chain unless
// static S3 keys are configured.
func NewS3(ctx context.Context, name string, settings S3Settings) (*S3, error) {
	loadOptions := []func(*awsconfig.LoadOptions) error{awsconfig.WithRegion(settings.Region)}
	if settings.AccessKeyID != "" {
		loadOptions = append(loadOptions, awsconfig.WithCredentialsProvider(
			credentials.NewStaticCredentialsProvider(settings.AccessKeyID, settings.SecretAccessKey, "")))
	}
	cfg, err := awsconfig.LoadDefaultConfig(ctx, loadOptions...)
	if err != nil {
		return nil, err
	}
	client := s3.NewFromConfig(cfg, func(o *s3.Options) {
		if settings.Endpoint != "" {
			o.BaseEndpoint = aws.String(settings.Endpoint)
		}
		o.UsePathStyle = settings.ForcePathStyle
	})
	return &S3{name: name, bucket: settings.Bucket, client: client, presign: s3.NewPresignClient(client)}, nil
}

// NewS3WithClient is for tests.
func NewS3WithClient(name, bucket string, client S3API, presign *s3.PresignClient) *S3 {
	return &S3{name: name, bucket: bucket, client: client, presign: presign}
}

func (p *S3) Name() string { return p.name }

// Put meters the body into a temporary file (a seekable body is needed to
// sign the payload over plain-HTTP endpoints such as MinIO), then uploads it
// with SSE AES256 and an attachment disposition.
func (p *S3) Put(ctx context.Context, in storage.PutInput) (storage.StoredObject, error) {
	spool, err := os.CreateTemp("", "dingodocs-upload-*")
	if err != nil {
		return storage.StoredObject{}, err
	}
	defer func() { spool.Close(); os.Remove(spool.Name()) }()
	m := newMeter(in.Body)
	if _, err := io.Copy(spool, limitExpectedReader(m, in.ExpectedSize)); err != nil {
		return storage.StoredObject{}, err
	}
	if in.ExpectedSize >= 0 && in.ExpectedSize != m.size {
		return storage.StoredObject{}, ErrSizeMismatch
	}
	if _, err := spool.Seek(0, io.SeekStart); err != nil {
		return storage.StoredObject{}, err
	}
	_, err = p.client.PutObject(ctx, &s3.PutObjectInput{
		Bucket:               aws.String(p.bucket),
		Key:                  aws.String(in.Key),
		Body:                 spool,
		ContentType:          aws.String(in.MediaType),
		ContentDisposition:   aws.String("attachment"),
		ContentLength:        aws.Int64(m.size),
		ServerSideEncryption: types.ServerSideEncryptionAes256,
	})
	if err != nil {
		return storage.StoredObject{}, err
	}
	return storage.StoredObject{
		Key: in.Key, Size: m.size, SHA256: m.sum(), MediaType: in.MediaType,
		EncryptionMetadata: map[string]string{"sse": "AES256"},
	}, nil
}

type sizedReadCloser struct {
	io.ReadCloser
	size int64
}

func (s sizedReadCloser) Size() int64 { return s.size }

func (p *S3) Get(ctx context.Context, key string) (io.ReadCloser, error) {
	out, err := p.client.GetObject(ctx, &s3.GetObjectInput{Bucket: aws.String(p.bucket), Key: aws.String(key)})
	if err != nil {
		return nil, err
	}
	if out.Body == nil {
		return nil, errors.New("Object body is unavailable")
	}
	if out.ContentLength != nil && *out.ContentLength >= 0 {
		return sizedReadCloser{ReadCloser: out.Body, size: *out.ContentLength}, nil
	}
	return out.Body, nil
}

func (p *S3) Delete(ctx context.Context, key string) error {
	_, err := p.client.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: aws.String(p.bucket), Key: aws.String(key)})
	return err
}

// Destroy removes every version and delete marker of exactly key, keeping
// the current marker until the data is gone, and fails if any remain.
func (p *S3) Destroy(ctx context.Context, key string) error {
	deletion, err := p.client.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: aws.String(p.bucket), Key: aws.String(key)})
	if err != nil {
		return err
	}
	if !aws.ToBool(deletion.DeleteMarker) && deletion.VersionId == nil {
		return nil
	}
	versions, markers, err := p.storedVersions(ctx, key)
	if err != nil {
		return err
	}
	for _, id := range append(versions, markers...) {
		if _, err := p.client.DeleteObject(ctx, &s3.DeleteObjectInput{
			Bucket: aws.String(p.bucket), Key: aws.String(key), VersionId: aws.String(id),
		}); err != nil {
			return err
		}
	}
	versions, markers, err = p.storedVersions(ctx, key)
	if err != nil {
		return err
	}
	if len(versions) > 0 || len(markers) > 0 {
		return errors.New("Evidence versions remain after deletion")
	}
	return nil
}

func (p *S3) storedVersions(ctx context.Context, key string) (versions, markers []string, err error) {
	const maxVersionPages = 10_000
	var keyMarker, versionMarker *string
	for pages := 0; pages < maxVersionPages; pages++ {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		page, err := p.client.ListObjectVersions(ctx, &s3.ListObjectVersionsInput{
			Bucket: aws.String(p.bucket), Prefix: aws.String(key),
			KeyMarker: keyMarker, VersionIdMarker: versionMarker,
		})
		if err != nil {
			return nil, nil, err
		}
		for _, v := range page.Versions {
			if aws.ToString(v.Key) != key {
				continue
			}
			if v.VersionId == nil {
				return nil, nil, errors.New("Missing evidence version identifier")
			}
			versions = append(versions, *v.VersionId)
		}
		for _, m := range page.DeleteMarkers {
			if aws.ToString(m.Key) != key {
				continue
			}
			if m.VersionId == nil {
				return nil, nil, errors.New("Missing evidence version identifier")
			}
			markers = append(markers, *m.VersionId)
		}
		if !aws.ToBool(page.IsTruncated) || (page.NextKeyMarker != nil && *page.NextKeyMarker > key) {
			return versions, markers, nil
		}
		if page.NextKeyMarker == nil ||
			(aws.ToString(page.NextKeyMarker) == aws.ToString(keyMarker) &&
				aws.ToString(page.NextVersionIdMarker) == aws.ToString(versionMarker)) {
			return nil, nil, errors.New("Incomplete evidence version listing")
		}
		keyMarker, versionMarker = page.NextKeyMarker, page.NextVersionIdMarker
	}
	return nil, nil, errors.New("Incomplete evidence version listing")
}

func (p *S3) Exists(ctx context.Context, key string) (bool, error) {
	_, err := p.client.HeadObject(ctx, &s3.HeadObjectInput{Bucket: aws.String(p.bucket), Key: aws.String(key)})
	if err == nil {
		return true, nil
	}
	if isS3NotFound(err) {
		return false, nil
	}
	return false, err
}

func isS3NotFound(err error) bool {
	var notFound *types.NotFound
	var noSuchKey *types.NoSuchKey
	if errors.As(err, &notFound) || errors.As(err, &noSuchKey) {
		return true
	}
	var respErr *awshttp.ResponseError
	if errors.As(err, &respErr) && respErr.HTTPStatusCode() == http.StatusNotFound {
		return true
	}
	var apiErr interface{ ErrorCode() string }
	if errors.As(err, &apiErr) {
		code := apiErr.ErrorCode()
		return code == "NotFound" || code == "NoSuchKey" || code == "404"
	}
	return false
}

// CreateDownloadURL presigns a GET that always downloads as an attachment
// with a passive content type (TTL clamped to 30..900 seconds).
func (p *S3) CreateDownloadURL(ctx context.Context, key string, expires time.Duration, o storage.DownloadURLOptions) (string, error) {
	ttl := min(900*time.Second, max(30*time.Second, expires))
	req, err := p.presign.PresignGetObject(ctx, &s3.GetObjectInput{
		Bucket:                     aws.String(p.bucket),
		Key:                        aws.String(key),
		ResponseContentDisposition: aws.String(AttachmentDisposition(o.Filename)),
		ResponseContentType:        aws.String(DownloadContentType(o.ContentType)),
	}, s3.WithPresignExpires(ttl))
	if err != nil {
		return "", err
	}
	return req.URL, nil
}

func (p *S3) HealthCheck(ctx context.Context) error {
	_, err := p.client.HeadBucket(ctx, &s3.HeadBucketInput{Bucket: aws.String(p.bucket)})
	return err
}
