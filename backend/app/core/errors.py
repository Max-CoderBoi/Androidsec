"""Consistent error type. Responses look like: {"error": {"code": "...", "message": "..."}}."""

from fastapi import HTTPException


class AppError(HTTPException):
    def __init__(self, status_code: int, code: str, message: str, headers: dict | None = None) -> None:
        super().__init__(status_code=status_code, detail={"code": code, "message": message}, headers=headers)
        self.code = code
        self.message = message


def bad_request(message: str, code: str = "bad_request") -> AppError:
    return AppError(400, code, message)


def not_found(message: str = "Resource not found.", code: str = "not_found") -> AppError:
    return AppError(404, code, message)


def conflict(message: str, code: str = "conflict") -> AppError:
    return AppError(409, code, message)


def unprocessable(message: str, code: str = "validation_error") -> AppError:
    return AppError(422, code, message)


def unavailable(message: str, code: str = "service_unavailable") -> AppError:
    return AppError(503, code, message)
