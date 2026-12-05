# 目录列表暴露靶场：故意开目录浏览，并留下 .git/config 和备份文件。
# 这是最典型的「运维疏忽」，nuclei 的 exposures 模板组应当命中。
FROM python:3.12-alpine

WORKDIR /site

# 故意留一个可读的 .git/config —— nuclei 的 exposed-git 模板会打 /.git/config
RUN mkdir -p .git backup admin && \
    printf '[core]\n\trepositoryformatversion = 0\n\tbare = false\n' > .git/config && \
    printf 'DB_HOST=10.0.0.5\nDB_USER=root\nDB_PASS=Sup3rS3cret\n' > .env && \
    printf 'dump of users table\n1,admin,5f4dcc3b5aa765d61d8327deb882cf99\n' > backup/users.sql && \
    printf 'hello\n' > index.html

# 关掉目录列表就等于没漏洞了，所以这里必须开着
EXPOSE 8089
CMD ["python3", "-m", "http.server", "8089", "--directory", "/site"]
